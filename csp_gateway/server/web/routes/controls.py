import asyncio
import logging
from time import monotonic

from fastapi import APIRouter, BackgroundTasks, HTTPException, Request, Response

from csp_gateway.utils import Controls, EngineNotRunningException, GatewayException

from ..authorization import require
from ..utils import get_default_responses
from .shared import get_fully_qualified_type_name, prepare_response, response_model_for

log = logging.getLogger(__name__)


_WAIT_THRESHOLD = 0.1
# How long start/stop wait for the graph to change state, so the reply (and a status read after it) reflects it
_STATE_CHANGE_TIMEOUT = 10

# Get the fully qualified type name for Controls
_CONTROLS_FQ_TYPE_NAME = get_fully_qualified_type_name(Controls)

__all__ = (
    "add_controls_available_channels",
    "add_controls_routes",
)

_NOT_RUNNING_RESPONSES = {503: {"description": "The csp graph is not running"}}
_CONFLICT_RESPONSES = {409: {"description": "The csp graph is not in a state that allows this"}}


async def _wait_for(condition) -> None:
    deadline = monotonic() + _STATE_CHANGE_TIMEOUT
    while not condition() and monotonic() < deadline:
        await asyncio.sleep(_WAIT_THRESHOLD)


def _heartbeat_not_running(gateway) -> Response:
    """The heartbeat body with a `waiting` (deferred, not started yet) or `stopped` status, as a `503`."""
    status = "waiting" if gateway.output.is_alive() else "stopped"
    response = prepare_response(Controls(name="heartbeat", status=status), is_list_model=False)
    response.status_code = 503
    return response


def add_controls_routes(api_router: APIRouter, field: str) -> None:
    if field == "heartbeat":
        # Add heartbeat channel
        @api_router.get(
            "/heartbeat",
            responses={**get_default_responses(), **_NOT_RUNNING_RESPONSES},
            response_model=response_model_for(Controls),
            name="Get Heartbeat",
            openapi_extra={"type_": _CONTROLS_FQ_TYPE_NAME} if _CONTROLS_FQ_TYPE_NAME else None,
        )
        async def heartbeat(request: Request) -> Controls:
            """
            This endpoint is a lightweight `ping`/`pong` endpoint that can be used to determine the status of the underlying webserver.

            While the csp graph is not running, it returns `503` with `status` set to `waiting` (deferred, not started yet)
            or `stopped`.
            """
            gateway = request.app.gateway
            if not gateway.running:
                return _heartbeat_not_running(gateway)

            data = Controls(name="heartbeat")

            # Throw 404 if not a supported channel
            if not hasattr(request.app.gateway.channels, "controls"):
                raise HTTPException(status_code=404, detail="Channel not found: controls")

            # send data to csp
            request.app.gateway.channels.send("controls", data)

            # don't care about the result
            while data.status != "ok":
                if not gateway.running:
                    # The graph stopped before answering
                    return _heartbeat_not_running(gateway)
                await asyncio.sleep(_WAIT_THRESHOLD)

            return prepare_response(data, is_list_model=False)

    elif field == "stats":

        @api_router.get(
            "/stats",
            responses={**get_default_responses(), **_NOT_RUNNING_RESPONSES},
            response_model=response_model_for(Controls),
            name="Get CSP Stats",
            openapi_extra={"type_": _CONTROLS_FQ_TYPE_NAME} if _CONTROLS_FQ_TYPE_NAME else None,
        )
        async def stats(request: Request) -> Controls:
            """This endpoint will collect and return various engine and system stats, including:

            - CPU utilization (`cpu`)
            - Virtual memory utilization (`memory`)
            - Total memory available (`memory-total`)
            - Current system time (`now`)
            - CSP engine time (`csp-now`)
            - Hostname (`host`)
            - Username (`user`)
            """
            data = Controls(name="stats")

            # Throw 404 if not a supported channel
            if not hasattr(request.app.gateway.channels, "controls"):
                raise HTTPException(status_code=404, detail="Channel not found: controls")
            require(request, "send", "controls", [data])

            # send data to csp
            request.app.gateway.channels.send("controls", data)

            while not data.data:
                if not request.app.gateway.running:
                    raise EngineNotRunningException("The csp graph stopped before answering")
                await asyncio.sleep(_WAIT_THRESHOLD)
            data.update_str()

            return prepare_response(data, is_list_model=False)

    elif field == "shutdown":

        @api_router.post(
            "/shutdown",
            responses=get_default_responses(),
            response_model=response_model_for(Controls),
            name="Shutdown Server",
            openapi_extra={"type_": _CONTROLS_FQ_TYPE_NAME} if _CONTROLS_FQ_TYPE_NAME else None,
        )
        async def shutdown(request: Request, background_tasks: BackgroundTasks) -> Controls:
            """
            **WARNING:** Use this endpoint with caution.

            This endpoint will cleanly shutdown the engine and webserver. It is used for the kill switch in UIs.
            """
            data = Controls(name="shutdown", status="ok")
            require(request, "send", "controls", [data])
            # FIXME ugly
            background_tasks.add_task(request.app.gateway.stop, user_initiated=True)

            return prepare_response(data, is_list_model=False)

    elif field == "start":

        @api_router.post(
            "/start",
            responses={**get_default_responses(), **_CONFLICT_RESPONSES},
            response_model=response_model_for(Controls),
            name="Start Graph",
            openapi_extra={"type_": _CONTROLS_FQ_TYPE_NAME} if _CONTROLS_FQ_TYPE_NAME else None,
        )
        async def start(request: Request) -> Controls:
            """
            This endpoint starts a deferred csp graph (`defer=True` or a `starttime`), without waiting for its start time.

            Waits (up to 10 seconds) for the graph to start running. Returns `409` if the graph is not deferred, or has
            already been started or stopped.
            """
            data = Controls(name="start", status="ok")
            require(request, "send", "controls", [data])
            gateway = request.app.gateway
            try:
                gateway.start_graph()
            except GatewayException as e:
                raise HTTPException(status_code=409, detail=str(e))
            await _wait_for(lambda: gateway.running or not gateway.output.is_alive())

            return prepare_response(data, is_list_model=False)

    elif field == "stop":

        @api_router.post(
            "/stop",
            responses={**get_default_responses(), **_CONFLICT_RESPONSES},
            response_model=response_model_for(Controls),
            name="Stop Graph",
            openapi_extra={"type_": _CONTROLS_FQ_TYPE_NAME} if _CONTROLS_FQ_TYPE_NAME else None,
        )
        async def stop(request: Request) -> Controls:
            """
            **WARNING:** Use this endpoint with caution.

            This endpoint stops the csp graph, or cancels a deferred graph that has not started yet. The graph cannot be
            started again. The webserver shuts down with it if `shutdown_on_graph_exit` is `always` (the default unless the
            graph was deferred).

            Waits (up to 10 seconds) for the graph to stop. Returns `409` if the graph is not running.
            """
            data = Controls(name="stop", status="ok")
            require(request, "send", "controls", [data])
            gateway = request.app.gateway
            try:
                gateway.stop_graph()
            except GatewayException as e:
                raise HTTPException(status_code=409, detail=str(e))
            await _wait_for(lambda: not gateway.output.is_alive())

            return prepare_response(data, is_list_model=False)

    else:
        raise ValueError(f"Unsupported controls field: {field}. Supported fields are 'heartbeat', 'stats', 'shutdown', 'start', and 'stop'.")


def add_controls_available_channels(api_router: APIRouter, fields: set[str] | None = None) -> None:
    @api_router.get(
        "/",
        responses=get_default_responses(),
        response_model=list[str],
    )
    async def get_controls(request: Request) -> list[str]:
        """
        This endpoint will return a list of string values of all available channels under the `/controls` route.
        """
        return sorted(fields if fields else ("heartbeat", "stats", "shutdown", "start", "stop"))
