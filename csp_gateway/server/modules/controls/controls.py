import getpass
import socket
import threading
from datetime import UTC, datetime
from typing import TYPE_CHECKING

try:
    import psutil
except ImportError:
    # Hold and raise in model validator
    psutil = None

try:
    import resource
except ImportError:
    # Not available on Windows
    resource = None

import csp
from csp import ts

from csp_gateway.server import GatewayChannels, GatewayModule

# Imported from the leaf module, not the `csp_gateway.server` package: that package re-exports
# `.modules` before `.web`, so it is only partially initialized while this module is imported.
from csp_gateway.server.web import GatewayWebApp
from csp_gateway.utils import Controls

if TYPE_CHECKING:
    from csp_gateway.server.web.spaday_ui import GatewayUI

_HOSTNAME = socket.gethostname()
_USER = getpass.getuser()


class MountControls(GatewayModule):
    mount_heartbeat: bool = True
    mount_stats: bool = True
    mount_shutdown: bool = True
    mount_start: bool = True
    mount_stop: bool = True

    def connect(self, channels: GatewayChannels) -> None:
        self.subscribe(channels.get_channel("controls"))
        channels.add_send_channel("controls")

    def rest(self, app: GatewayWebApp) -> None:
        available = []
        if self.mount_heartbeat:
            app.add_controls_api(field="heartbeat", version=self.api_version)
            available.append("heartbeat")
        if self.mount_stats:
            app.add_controls_api(field="stats", version=self.api_version)
            available.append("stats")
        if self.mount_shutdown:
            app.add_controls_api(field="shutdown", version=self.api_version)
            available.append("shutdown")
        if self.mount_start:
            app.add_controls_api(field="start", version=self.api_version)
            available.append("start")
        if self.mount_stop:
            app.add_controls_api(field="stop", version=self.api_version)
            available.append("stop")

        app.add_controls_available_channels(fields=set(available), version=self.api_version)

    def ui(self, app: "GatewayUI") -> None:
        # Add a guarded shutdown ("kill switch") to the spaday settings drawer, matching the
        # power button in the React UI. Only when the shutdown control is actually mounted.
        from spaday import element

        from csp_gateway.server.web.spaday_ui import Region

        if self.mount_shutdown:
            app.add(
                Region.DRAWER_RIGHT,
                app.confirm_button("Shutdown", app.web_app.api_path("/controls/shutdown", self.api_version), variant="danger"),
                order=-100,
            )
        if not (self.mount_start or self.mount_stop):
            return

        start_disabled = stop_disabled = refresh = None
        if self.mount_heartbeat:
            from spaday.actions import CallEndpoint, any_, eq, item, not_

            # The buttons follow the heartbeat's status (`ok`, or `waiting` / `stopped` while the graph is not
            # running), refreshed whenever the settings drawer opens and after either button is used.
            refresh = CallEndpoint("GET", app.url(app.web_app.api_path("/controls/heartbeat", self.api_version)), result="graph")
            app.on_settings_open(refresh)
            # Seeded until the first refresh. The heartbeat body is a list of one, read with `item()` from a
            # repeater, as a store path cannot index into a list; keyed by `name` so a refresh updates in place.
            app.seed_store(graph={"body": [{"name": "heartbeat", "status": ""}]})
            start_disabled = not_(eq(item("status"), "waiting"))
            stop_disabled = not_(any_(eq(item("status"), "ok"), eq(item("status"), "waiting")))

        buttons = element("div").style(display="contents")
        if self.mount_start:
            url = app.web_app.api_path("/controls/start", self.api_version)
            buttons = buttons.child(app.confirm_button("Start Graph", url, variant="brand", disabled=start_disabled, then=refresh))
        if self.mount_stop:
            url = app.web_app.api_path("/controls/stop", self.api_version)
            buttons = buttons.child(app.confirm_button("Stop Graph", url, variant="danger", disabled=stop_disabled, then=refresh))
        if self.mount_heartbeat:
            from spaday.components.shell import Each

            buttons = Each(buttons, field="graph.body", key="name")
        app.add(Region.DRAWER_RIGHT, buttons, order=-101)

    @csp.node
    def manage_controls(self, data: ts[Controls]):
        if csp.ticked(data):
            # TODO better check if "seen"
            if data.name == "heartbeat":
                # don't have to do anything
                data.status = "ok"

            elif data.name == "stats" and not data.data:
                stats = {}

                # Machine information
                stats["cpu"] = psutil.cpu_percent() if psutil else None
                stats["memory"] = psutil.virtual_memory().percent if psutil else None
                stats["memory-total"] = round(
                    psutil.virtual_memory().available * 100 / psutil.virtual_memory().total if psutil else 0,
                    2,
                )

                # Process and thread information
                current_process = psutil.Process() if psutil else None
                stats["pid"] = current_process.pid if current_process else None
                stats["active_threads"] = threading.active_count()

                # Get max threads from ulimit
                if resource:
                    _, hard_limit = resource.getrlimit(resource.RLIMIT_NPROC)
                    stats["max_threads"] = hard_limit if hard_limit != resource.RLIM_INFINITY else "unlimited"
                else:
                    stats["max_threads"] = None

                # Time information
                stats["now"] = datetime.now(UTC)
                stats["csp-now"] = csp.now()

                stats["host"] = _HOSTNAME
                stats["user"] = _USER

                data.data = stats
                data.status = "ok"  # we mark as ok at the end only after we have all the data

    @csp.graph
    def subscribe(self, data: ts[Controls]):
        self.manage_controls(data)
