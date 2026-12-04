import logging
import multiprocessing.pool
import os
import signal
import warnings
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from socket import gethostname
from threading import Event, Lock, RLock
from time import monotonic, sleep
from typing import Any, Literal

import csp
from csp import ts
from csp.impl.wiring import MAX_END_TIME as CSP_MAX_END_TIME
from csp.impl.wiring.threaded_runtime import ThreadRunner
from pydantic import Field, PrivateAttr, TypeAdapter, create_model, model_validator

from csp_gateway.server.settings import Settings
from csp_gateway.utils import EngineNotRunningException, GatewayException

from .csp import Channels, ChannelsFactory, ChannelsType, Module

__all__ = (
    "Gateway",
    "GatewayChannels",
    "GatewayModule",
)


log = logging.getLogger(__name__)

# How often startup re-checks that the csp thread is still alive while waiting for it to signal.
_STARTUP_LIVENESS_INTERVAL = 0.1

# `starttime` / `endtime` arrive as strings from hydra config. timedelta is tried first so a bare
# number is read as seconds rather than as a unix timestamp.
_RUN_TIME_ADAPTER = TypeAdapter(timedelta | datetime | None)


def _parse_run_time(value: datetime | timedelta | str | None) -> datetime | timedelta | None:
    if isinstance(value, str):
        # A numeric string would otherwise parse as a unix timestamp
        try:
            value = float(value)
        except ValueError:
            pass
    return _RUN_TIME_ADAPTER.validate_python(value)


def _as_local(value: datetime | timedelta | None) -> datetime | timedelta | None:
    return value.astimezone() if isinstance(value, datetime) and value.tzinfo is None else value


class _DeferredStart:
    """Releases a deferred graph exactly once: at `at`, on request, or as a cancellation."""

    def __init__(self, at: datetime | None):
        self.at = at
        self.built = Event()
        self.cancelled = False
        self._released = Event()
        self._lock = Lock()

    def release(self, cancel: bool = False) -> bool:
        with self._lock:
            if self._released.is_set():
                return False
            self.cancelled = cancel
            self._released.set()
            return True

    def wait(self) -> bool:
        """Block until released, returning False if the start was cancelled."""
        timeout = None if self.at is None else max((self.at - datetime.now(UTC)).total_seconds(), 0)
        if not self._released.wait(timeout):
            self.release()
        return not self.cancelled


class _DeferredThreadRunner(ThreadRunner):
    """A `ThreadRunner` that builds the graph immediately but only runs the engine once `deferred_start` is released.

    The engine starts at the time of release, so timers and a `timedelta` endtime count from then. As the start time is
    not known while the graph is built, `csp.engine_start_time()` and `csp.engine_end_time()` are None during wiring.
    """

    @staticmethod
    def _run(output, graph, stopper, *args, deferred_start: _DeferredStart, endtime=CSP_MAX_END_TIME, realtime=True, **kwargs):
        try:
            context = csp.build_graph(ThreadRunner._wrapped_graph, graph, stopper, *args, realtime=realtime)
            deferred_start.built.set()
            if deferred_start.wait():
                output["result"] = csp.run(context, endtime=endtime, realtime=realtime, **kwargs)
        except Exception as e:  # noqa: BLE001 -- as in ThreadRunner, any graph error is handed to `join`
            output["exc_info"] = e


class GatewayChannels(Channels):
    pass


class GatewayModule(Module[GatewayChannels]):
    model_config = {
        "ignored_types": (
            csp.impl.wiring.GraphDefMeta,
            csp.impl.wiring.NodeDefMeta,
        ),
    }

    def __hash__(self):
        # So that csp doesn't complain about inability to memoize
        return id(self)

    def shutdown(self):
        """Perform cleanup when the module is shutting down"""
        return


class Gateway(ChannelsFactory[GatewayChannels]):
    """The Gateway defines a combination of channels and a collection of modules that get and send data to the channels.

    Furthermore, it builds the underling csp event processing graph, as well as the web application (for the REST, web sockets and graphical interfaces).
    It also contains settings to define the behavior of the web application and how the csp graph should be run.
    """

    # For pydantic 2
    model_config = {"ignored_types": (csp.impl.wiring.GraphDefMeta, csp.impl.wiring.NodeDefMeta), "arbitrary_types_allowed": True}

    modules: list[GatewayModule] = Field([], description="The list of modules that will operate on the channels.")

    # Substructures
    settings: Settings = Field(default_factory=Settings, description="Generic settings for the gateway")
    web_app: Any = Field(None, description="The gateway will populate this field with the web application handle once started.")
    channels_model: type[GatewayChannels] = Field(
        default=GatewayChannels,
        description="The type of the channels. Users of a `Gateway` are expected to pass `channels`, and `channels_model` will"
        "be automatically inferred from the type. Developers can subclass `Gateway` and set the default value of"
        "`channels_model` to be the specific type of channels that users must provide.",
    )

    # Running attributes
    output: Any = Field(None, description="(Running attribute). The gateway will save the output of the csp.graph run once complete to this field")
    graph_built: bool = Field(
        False,
        description="(Running attribute). The gateway will set this field to True when the application has detected the csp graph build is complete",
    )
    graph_build_failed: bool = Field(
        False, description="(Running attribute). The gateway will set this field to True if the csp graph build has failed"
    )
    running: bool = Field(False, description="(Running attribute). The gateway will set this field to True once the csp graph is running")
    _hydra_config: str | None = PrivateAttr(None)
    _in_test: bool = PrivateAttr(False)
    _module_shutdown_timeout: int = PrivateAttr()
    _dynamic_channels_instantiated: bool = PrivateAttr(False)
    _assignment_lock: Any = PrivateAttr(default_factory=RLock)
    # Signalled by the csp thread once the engine is running or the graph build has failed.
    _startup_complete: Event = PrivateAttr(default_factory=Event)
    # Set when the graph is deferred; gates the engine start.
    _deferred_start: _DeferredStart | None = PrivateAttr(None)
    _shutdown_on_graph_exit: Literal["always", "error", "never"] = PrivateAttr("always")
    # True while modules mount routes, which reads the built channels before the engine runs.
    _mounting: bool = PrivateAttr(False)

    def __init__(
        self,
        modules: list[Module[GatewayChannels]] | None = None,
        channels: ChannelsType = None,
        *args: str,
        **kwargs: str,
    ):
        log.info(f"Initializing Gateway - pid[{os.getpid()}]")
        channels = channels or GatewayChannels()
        # Note that the channels object passed into the init function here is not necessarily the channels object
        # that is used to build the graph. Things like dynamic channels can be added.
        super().__init__(*args, modules=modules, channels=channels, **kwargs)
        self.graph_built = False
        self.graph_build_failed = False
        self._in_test = False
        self._module_shutdown_timeout = 60

    def _instantiate_dynamic_channel(self, modules: list[Module[GatewayChannels]], channels: ChannelsType) -> GatewayChannels:
        if self._dynamic_channels_instantiated:
            return channels

        if modules is None:
            modules = []

        dynamic_channels = {}
        for m in modules:
            module_dynamic_channels = m.dynamic_channels() if hasattr(m, "dynamic_channels") else None
            if module_dynamic_channels:
                for n, t in module_dynamic_channels.items():
                    existing_type = dynamic_channels.get(n, None)
                    if existing_type is not None and t is not existing_type:
                        raise ValueError(f"Conflicting types for dynamic channel {n}.")

                    dynamic_channels[n] = t

        if dynamic_channels:
            dynamic_channel_kwargs = {n: (ts[t], None) for n, t in dynamic_channels.items()}
            base_class = type(channels)
            new_channel_name = f"{base_class.__name__}WithDynamicChannels"
            channels_type = create_model(new_channel_name, __base__=base_class, **dynamic_channel_kwargs)
            channels = channels_type(**{f: getattr(channels, f) for f in channels.model_dump(exclude_defaults=True)})

        self._dynamic_channels_instantiated = True
        return channels

    @model_validator(mode="before")
    @classmethod
    def _model_validate(cls, values):
        """Root validator to append "user_modules" to list of modules."""
        values["modules"] = values.get("modules") or []
        values["modules"].extend(values.pop("user_modules", []))
        return values

    def __getattribute__(self, attr: str) -> Any:
        if attr in ("channels", "state") and not self.running and not self._mounting:
            raise EngineNotRunningException(f"Can only access `{attr}` when engine is running")
        return object.__getattribute__(self, attr)

    def __setattr__(self, name: str, value: Any) -> None:
        lock = getattr(self, "_assignment_lock", None)
        if lock is None:
            super().__setattr__(name, value)
        else:
            with lock:
                super().__setattr__(name, value)

    @csp.graph
    def graph(self, user_graph: Callable[[GatewayChannels], Any] | None = None):  # type: ignore[no-untyped-def]
        """Generates the csp graph corresponding to the gateway application.

        This is the graph that will be called by the `start` method

        This function can be passed to a csp.run call directly, which is especially useful if you want to control the graph running
        yourself, perhaps to save the output values from csp.add_graph_output, or to customize the arguments passed
        to csp.run further (for profiling, etc).

        Args:
            user_graph: A function that will be called with the channels to augment the existing application graph.
        """
        # Detect csp stopped, call first so it executes its stop block first
        self._stop_csp_detector()

        try:
            self.channels = self.build(channels=self._instantiate_dynamic_channel(self.modules, object.__getattribute__(self, "channels")))

            self.graph_built = True

            if user_graph:
                user_graph_result = user_graph(object.__getattribute__(self, "channels"))
                if user_graph_result is None:
                    # add a placeholder to ensure exit does not use os._exit
                    user_graph_result = csp.const(True)
                csp.add_graph_output("user_graph", user_graph_result)

        except Exception:
            self.graph_build_failed = True
            self._startup_complete.set()
            raise

        log.info("Launching CSP")
        csp.log(logging.INFO, "CSP Running", csp.const(True), logger=log)

        # Detect csp started, call last so it executes its start block last
        self._start_csp_detector()

    @csp.node
    def _start_csp_detector(self):
        with csp.start():
            self.running = True
            self._startup_complete.set()

    @csp.node
    def _stop_csp_detector(self):
        with csp.stop():
            self.running = False

    def start(
        self,
        user_graph: Any | None = None,
        realtime: bool = True,
        block: bool = True,
        show: bool = False,
        rest: bool = False,
        ui: bool = False,
        _in_test: bool = False,
        starttime: datetime | timedelta | str | None = None,
        endtime: datetime | timedelta | str | None = None,
        build_timeout: int = 30,
        module_shutdown_timeout: int = 60,
        defer: bool = False,
        shutdown_on_graph_exit: Literal["always", "error", "never"] | None = None,
        **uvicorn_kwargs: Any,
    ) -> None:
        """Starts the application corresponding to the Gateway.

        Depending on the provided settings, this will start the web application as well as run the csp graph.
        To return the csp graph independent of the web application, look at the `graph` method.

        Args:
            user_graph: A function that will be called with the channels to augment the existing application graph.
            realtime: Whether to run the csp graph in realtime mode
            block: Whether the csp graph should be run in the foreground or on a background thread. Selecting `rest=True`
                will force this setting to False.
            show: Whether to write the csp graph to file (tmp.png) and return without running.
            rest: Whether to launch the web application as part of the Gateway (i.e. for the REST endpoints). If `True`, will
                force `block=False`.
            ui: Whether to equip the web application with the pieces necessary to run the Perspective-based UI.
            starttime: Start time of the csp graph run, or a `timedelta` delay (a number is seconds) from now. With
                `realtime` and `rest` (or `defer`), a future `starttime` defers the graph (see `defer`), and a datetime
                without a timezone is local time; otherwise it is UTC, as in csp.
            endtime: End time of the csp graph run, or a `timedelta` runtime counted from the graph start. Timezones and
                numbers are read as for `starttime`.
            build_timeout: Timeout that the web application uses to wait for the csp graph to start running successfully in the background.
                If the csp graph is not running by the timeout, the web application will shut down.
            module_shutdown_timeout: Timeout that the shutdown method uses to wait for all the modules to shutdown
            defer: Build the graph and start the web application without running the graph until `start_graph` is called
                (`POST /controls/start`). A future `starttime` defers the graph without this flag, until `starttime` or
                `start_graph`, whichever is first; a past `starttime` starts it immediately, catching up from
                `starttime`, either way. Requires `realtime=True` and forces `block=False`.
            shutdown_on_graph_exit: Whether the web application shuts down once the graph stops: `"always"`, only when
                the graph raised (`"error"`), or `"never"` (keep serving until shutdown). Defaults to `"error"` for a
                deferred graph and `"always"` otherwise.
            uvicorn_kwargs: Additional kwargs to pass to the [uvicorn server config](https://www.uvicorn.org/settings/). Also see `GatewayWebApp`.
        """
        # to avoid hard shutdown, starting webserver, etc
        self._in_test = _in_test
        self._module_shutdown_timeout = module_shutdown_timeout
        if defer and not realtime:
            raise ValueError("`defer=True` requires `realtime=True`")
        if shutdown_on_graph_exit not in (None, "always", "error", "never"):
            raise ValueError(f"Unknown `shutdown_on_graph_exit`: {shutdown_on_graph_exit!r}")
        starttime = _parse_run_time(starttime)
        endtime = _parse_run_time(endtime)
        if isinstance(starttime, timedelta):
            starttime = datetime.now(UTC) + starttime
        # The graph may be deferred, which is scheduled on the wall clock, so naive times are local. Otherwise they
        # keep csp's meaning (UTC), which replays from a past starttime line up against.
        wall_clock = realtime and (rest or defer)
        if wall_clock:
            starttime = _as_local(starttime)
            endtime = _as_local(endtime)
        # A future starttime defers the graph so the web application can be up before it runs. A past one starts
        # it now, catching up from starttime as csp does; `defer` alone only waits for `start_graph`.
        run_on_thread = rest or defer
        if starttime is not None:
            defer = wall_clock and starttime > datetime.now(UTC)
        self._shutdown_on_graph_exit = shutdown_on_graph_exit or ("error" if defer else "always")

        # Back-compat: in csp-gateway <2.5 auth was configured via
        # `Settings.AUTHENTICATE` / `Settings.API_KEY`. Apply those onto the
        # `MountAPIKeyMiddleware` instance (if present) with a deprecation warning.
        self._apply_legacy_auth_settings()

        try:
            if show:
                # Show graph and return without running
                os.makedirs("outputs", exist_ok=True)
                csp.show_graph(self.graph, user_graph, graph_filename="outputs/gateway.png")
                return

            if run_on_thread:
                # Run csp blocking on thread, run app in foreground
                block = False

            if defer:
                self._deferred_start = _DeferredStart(starttime)
                self.output = _DeferredThreadRunner(
                    self.graph,
                    user_graph,
                    deferred_start=self._deferred_start,
                    realtime=realtime,
                    endtime=endtime or CSP_MAX_END_TIME,
                )
            elif block:
                # If blocking, run csp in foreground
                self.output = csp.run(
                    self.graph,
                    user_graph,
                    realtime=realtime,
                    starttime=starttime,
                    endtime=endtime or CSP_MAX_END_TIME,
                )
            else:
                # If not blocking, run csp on thread
                self.output = csp.run_on_thread(
                    self.graph,
                    user_graph,
                    realtime=realtime,
                    starttime=starttime,
                    endtime=endtime or CSP_MAX_END_TIME,
                )

            if rest:
                # these are temporary until a pydantic model is in place
                if isinstance(build_timeout, timedelta):
                    build_timeout = build_timeout.total_seconds()
                if isinstance(build_timeout, str):
                    build_timeout = int(build_timeout)

                # if graph shuts down or breaks, we need to shut down the web app
                # as well otherwise it "looks" like its running but its now
                self.web_app = self._build_web(ui=ui, timeout=build_timeout, _in_test=_in_test)
                log.info("Launching web server on:")
                url = f"http://{gethostname()}:{self.settings.PORT}"

                # Allow module sto log information at statup
                for module in self.modules:
                    _info = module.info(self.settings)
                    if _info:
                        log.info(_info)

                log.info(f"\tDocs: {url}/docs")
                log.info(f"\tDocs: {url}/redoc")

                # Run the web app
                # NOTE: this will block, except in test mode
                self.web_app.run(**uvicorn_kwargs)

            if _in_test:
                # return here, dont bother waiting
                return

            if rest:
                # send shutdown to csp if alive
                return self._shutdown()
            elif block:
                # wait for csp thread to be done
                return self._shutdown(wait=True)
            return self.output

        except KeyboardInterrupt:
            log.critical("Shutting down...(Keyboard Interrupt)")
            self._shutdown(user_initiated=True)
        except Exception:
            log.exception("Shutting down...")
            self._shutdown(user_initiated=False)
            # If we're here, we hit some form of error,
            # so re-raise it back to the caller
            raise

    def _apply_legacy_auth_settings(self) -> None:
        """Bridge old-style `Settings.AUTHENTICATE` / `Settings.API_KEY` onto the middleware.

        These used to live on `Settings`; they now live on `MountAPIKeyMiddleware`.
        Old configs still parse but do nothing, so we read them off `Settings`
        here and apply them with a `DeprecationWarning`. `AUTHENTICATE=False`
        drops the middleware. `API_KEY` gets copied onto the middleware's
        `api_key`. `AUTHENTICATE=True` with no middleware configured is an
        invalid configuration because startup would otherwise continue without
        enforcing the requested auth.

        Rip out when we stop supporting the old config shape.
        """
        authenticate = getattr(self.settings, "AUTHENTICATE", None)
        api_key = getattr(self.settings, "API_KEY", None)

        if authenticate is None and api_key is None:
            # Nothing to migrate — user is on the new layout (or simply didn't
            # set these), so don't nag them.
            return

        # Local import to avoid tightening coupling at module load.
        from csp_gateway.server.middleware.api_key import MountAPIKeyMiddleware

        middleware = next(
            (module for module in self.modules if isinstance(module, MountAPIKeyMiddleware)),
            None,
        )

        if authenticate is False:
            warnings.warn(
                "`Settings.AUTHENTICATE=False` is deprecated. To disable auth, omit `MountAPIKeyMiddleware` from your `modules` list instead.",
                DeprecationWarning,
                stacklevel=3,
            )
            if middleware is not None:
                self.modules = [module for module in self.modules if module is not middleware]
            # authenticate=False wins — don't also try to set api_key.
            return

        if api_key is not None:
            warnings.warn(
                "`Settings.API_KEY` is deprecated. Set `api_key` on your `MountAPIKeyMiddleware` instance directly.",
                DeprecationWarning,
                stacklevel=3,
            )
            if middleware is not None:
                middleware.api_key = api_key

        if authenticate is True and middleware is None:
            # User explicitly opted-in via Settings but didn't add the middleware
            # -- do not silently start without the auth they asked for.
            raise ValueError(
                "`Settings.AUTHENTICATE=True` requires a `MountAPIKeyMiddleware` in `modules`. "
                "Add one to enforce auth, or omit `Settings.AUTHENTICATE` to use the 2.5+ middleware config shape."
            )

    def _get_web_app_class(self) -> Any:
        # FIXME ugly
        from csp_gateway.server import GatewayWebApp

        return GatewayWebApp

    def _build_web(self, ui: bool, timeout: int, _in_test: bool = False) -> Any:
        log.info(f"Building server with: {self.settings}")

        web_app_class = self._get_web_app_class()
        web_app = web_app_class(
            self,
            csp_thread=self.output,
            ui=ui,
            settings=self.settings,
            logger=log,
            _in_test=_in_test,
        )

        # Wait until graph is built by csp thread
        # The csp thread signals both outcomes it can report, so the common paths wake immediately.
        # The polling interval is only a safety net for a thread that dies without signalling at all
        # (a failure raised inside csp.run before the graph function is entered).
        # A deferred graph is only built here, so wait for the build rather than the engine start.
        ready = self._deferred_start.built if self._deferred_start else self._startup_complete
        deadline = monotonic() + timeout
        while not ready.wait(_STARTUP_LIVENESS_INTERVAL):
            if not self.output.is_alive():
                break
            if monotonic() >= deadline:
                log.critical("Timeout during startup of graph, shutting down")
                raise RuntimeError("Graph start timeout")

        # Ordered so a build failure is always reported as one: the flag is set before the csp thread
        # unwinds, so it cannot be masked by the thread having since exited.
        if self.graph_build_failed:
            log.critical("Startup of graph failed, shutting down")
            raise RuntimeError("Graph build failure")

        if not (self.running or (self._deferred_start and self._deferred_start.built.is_set())):
            log.critical("Graph start failure")
            raise RuntimeError("Graph start failure")

        if self._deferred_start:
            when = self._deferred_start.at or "`start_graph` (POST /controls/start)"
            log.info(f"Graph built, deferring start until {when}")

        # Revisit each module and connect to rest, if necessary
        active = [module for module in self.modules if not module.disable]
        self._mounting = True
        try:
            for module in active:
                module.rest(web_app)

            # When the spaday UI provider is active, let modules contribute to the UI too. This is a
            # second pass so a module's `ui` can link to routes that any module mounted in `rest`.
            if web_app.ui is not None:
                for module in active:
                    module.ui(web_app.ui)
        finally:
            self._mounting = False

        web_app._finalize()

        return web_app

    def start_graph(self) -> None:
        """Run a deferred graph now, instead of waiting for its `starttime`."""
        if self._deferred_start is None:
            raise GatewayException("Graph can only be started on request if it was deferred (`defer=True` or a `starttime`)")
        if not self._deferred_start.release():
            raise GatewayException("Graph has already been started or stopped")
        log.warning("Starting graph on request")

    def stop_graph(self) -> None:
        """Stop the csp graph, or cancel a deferred graph that has not started yet.

        Unless `shutdown_on_graph_exit` is `"always"`, the web application keeps serving.
        A stopped graph cannot be started again.
        """
        if not isinstance(self.output, ThreadRunner) or not self.output.is_alive():
            raise GatewayException("Graph is not running")
        if self._deferred_start is not None and self._deferred_start.release(cancel=True):
            log.warning("Cancelling deferred graph start on request")
        else:
            log.warning("Stopping graph on request")
        self.output.stop_engine()

    def _keep_serving(self) -> bool:
        """Whether the web application should keep serving now that the csp thread is done."""
        if self._shutdown_on_graph_exit == "always":
            return False
        if self._shutdown_on_graph_exit == "never":
            return True
        try:
            self.output.join()
        except RuntimeError:
            # `join` re-raises any graph error as a RuntimeError
            return False
        return True

    def stop(self, **kwargs) -> Any:
        log.warning("Shutting down gateway...")

        if isinstance(self.output, csp.impl.wiring.threaded_runtime.ThreadRunner):
            # stop csp
            kwargs["user_initiated"] = True
            return self._shutdown(**kwargs)
        else:
            raise GatewayException("Gateway can only be stopped if started with `block=False`")

    def _shutdown(self, user_initiated: bool = True, wait: bool = False):
        # Now run through shutdown routine
        log.warning("Initiating shutdown...")

        if not isinstance(self.output, csp.impl.wiring.threaded_runtime.ThreadRunner):
            # nothing more to do
            return self.output

        if self._deferred_start is not None:
            # Unblock a deferred graph that is still waiting to start
            self._deferred_start.release(cancel=True)

        if not wait and self.output.is_alive():
            # First, try to stop the CSP thread if its alive
            try:
                self.output.stop_engine()
            except Exception:
                # If there was an error stopping it, we have an unclean shutdown
                log.exception("CSP `stop_engine` exception")
                raise

        # Now join the csp thread, allowing it to raise
        try:
            ret = self.output.join(suppress=False)
        except Exception:
            log.exception("CSP exception detected:")
            if self._shutdown_on_graph_exit == "always":
                raise
            # The web application kept serving, so the graph may have failed long before this shutdown; finish it.
            ret = None
            user_initiated = False

        # Invoke shutdown for each of the modules in parallel
        # NOTE: Modules should shutdown independently of each other
        log.warning("Shutting down modules...")
        pool = multiprocessing.pool.ThreadPool()
        result = pool.map_async(lambda mod: mod.shutdown(), self.modules)
        # Wait for modules to shutdown safely, all modules should shutdown within this time
        try:
            result.get(timeout=self._module_shutdown_timeout)
        except multiprocessing.TimeoutError:
            log.warning(f"Shutting down modules took more than {self._module_shutdown_timeout}, forcefully shutting down...")

        # NOTE: Avoid having long running jobs in shutdown since python does not allow
        # forcefull termination of running threads. Therefore the threads will keep runnning
        # until they complete or the parent process dies
        pool.terminate()

        # Now run through shutdown routine
        log.warning("Shutting down webserver...")

        if ret is not None:
            uvicorn_server = getattr(self.web_app, "_uvicorn_server", None)
            if self._shutdown_on_graph_exit != "always" and uvicorn_server is not None:
                # The web application outlives the graph, so its monitor will not stop it
                uvicorn_server.should_exit = True
            # return value to caller
            log.warning("Returning value to user")
            return ret

        # No output from graph
        log.warning("No graph outputs detected, initiating hard shutdown")

        # else exit
        if not self._in_test:
            if user_initiated:
                log.warning("Shutting down webserver - CLEAN")

                # try clean
                os._exit(0)

                # should not get here
                sleep(5)

            else:
                log.warning("Shutting down webserver - UNCLEAN")

                # try exit
                os._exit(1)

                sleep(5)

            # NOTE: should be unreachable
            log.warning("Shutting down webserver - SIGTERM")

            # force sigkill to self
            os.kill(os.getpid(), signal.SIGKILL)

    def __hash__(self):
        # So that csp doesn't complain about inability to memoize
        return id(self)
