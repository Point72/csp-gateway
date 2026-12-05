"""`Stage(owner=...)` restricts each staging area to the user who created it."""

from types import SimpleNamespace
from typing import Annotated

import csp
import pytest
from csp import ts
from fastapi.testclient import TestClient

from csp_gateway import Gateway, GatewayChannels, GatewayModule, GatewaySettings, GatewayStruct, MountRestRoutes, Stage
from csp_gateway.server.middleware.api_key_external import MountExternalAPIKeyMiddleware
from csp_gateway.server.middleware.auth_filter import AuthFilterMiddleware
from csp_gateway.server.modules.web.staging_panel import MountStagingPanel

_USERS = {
    "alice_key": {"user": "alice"},
    "bob_key": {"user": "bob"},
    "root_key": {"user": "root", "role": ["ops", "admin"]},
}


def _validator(api_key: str, settings, module) -> dict | None:
    return _USERS.get(api_key)


class Order(GatewayStruct):
    symbol: str = ""


class OwnedChannels(GatewayChannels):
    orders: Annotated[ts[Order], Stage(owner="user", admin={"role": "admin"})] = None
    drafts: Annotated[ts[Order], Stage()] = None


class OrdersModule(GatewayModule):
    def connect(self, channels: OwnedChannels) -> None:
        channels.set_channel(OwnedChannels.orders, csp.null_ts(Order))
        channels.set_channel(OwnedChannels.drafts, csp.null_ts(Order))


def _gateway(free_port, *auth) -> Gateway:
    return Gateway(
        modules=[OrdersModule(), MountRestRoutes(force_mount_all=True), *auth],
        channels=OwnedChannels(),
        settings=GatewaySettings(PORT=free_port),
    )


@pytest.fixture(scope="class")
def client(free_port):
    gateway = _gateway(free_port, MountExternalAPIKeyMiddleware(external_validator=_validator), AuthFilterMiddleware())
    gateway.start(rest=True, _in_test=True)
    try:
        yield TestClient(gateway.web_app.get_fastapi())
    finally:
        gateway.stop()


def _stage(client, key, symbol, query=""):
    response = client.post(f"/api/v1/stage/orders?token={key}{query}", json={"symbol": symbol})
    assert response.status_code == 200, response.text
    return response.json()


def _symbols(client, key) -> dict[str, list[str]]:
    return {sid: [record["symbol"] for record in records] for sid, records in client.put(f"/api/v1/stage/orders?token={key}").json().items()}


class TestStagingOwners:
    def test_scoped(self, client):
        alice = next(iter(_stage(client, "alice_key", "AAPL")))
        bob = next(iter(_stage(client, "bob_key", "MSFT")))

        # Each user sees only their own areas, and "latest" means their latest
        assert client.get("/api/v1/stage/orders?token=alice_key").json() == [alice]
        assert client.get("/api/v1/stage/orders?token=bob_key").json() == [bob]
        _stage(client, "bob_key", "IBM")
        assert _symbols(client, "bob_key") == {bob: ["MSFT", "IBM"]}
        # "All" means all of the user's own areas
        _stage(client, "bob_key", "TSLA", "&id=")
        assert _symbols(client, "alice_key") == {alice: ["AAPL"]}

        # Another user's staging area is treated as an unknown id
        assert client.post(f"/api/v1/stage/orders?token=bob_key&id={alice}", json={"symbol": "X"}).status_code == 400
        assert client.get(f"/api/v1/stage/orders?token=bob_key&id={alice}").json() == []
        assert client.patch(f"/api/v1/stage/orders?token=bob_key&id={alice}").json() == {}
        assert client.delete("/api/v1/stage/orders?token=bob_key&id=").status_code == 200
        assert _symbols(client, "alice_key") == {alice: ["AAPL"]}
        assert _symbols(client, "bob_key") == {}

        # Admins see and change every staging area
        assert alice in client.get("/api/v1/stage/orders?token=root_key").json()
        assert client.patch(f"/api/v1/stage/orders?token=root_key&id={alice}").json()[alice][0]["symbol"] == "AAPL"

    def test_unowned_channel_shared(self, client):
        sid = next(iter(client.post("/api/v1/stage/drafts?token=alice_key", json={"symbol": "AAPL"}).json()))
        assert sid in client.get("/api/v1/stage/drafts?token=bob_key").json()

    def test_staging_panel_per_viewer(self, client):
        client.delete("/api/v1/stage/orders?token=root_key&id=")
        _stage(client, "alice_key", "AAPL")
        _stage(client, "bob_key", "MSFT")
        panel = MountStagingPanel()
        panel.channels = client.app.gateway.channels
        panel.app = SimpleNamespace(web_app=client.app.gateway.web_app, api_url=lambda path, version: path)
        assert panel._owner_channels(panel.channels) == ["orders"]

        def symbols(identity):
            return sorted(
                cell.value
                for area in panel._snapshot(identity).areas
                if area.channel == "orders"
                for record in area.records
                for cell in record.cells
                if cell.id == "symbol"
            )

        assert symbols(_USERS["alice_key"]) == ["AAPL"]
        assert symbols(_USERS["root_key"]) == ["AAPL", "MSFT"]
        assert symbols(None) == []


def test_no_identity(free_port):
    # With nothing to provide an identity, staging areas tied to users cannot be used
    gateway = _gateway(free_port)
    gateway.start(rest=True, _in_test=True)
    try:
        client = TestClient(gateway.web_app.get_fastapi())
        response = client.post("/api/v1/stage/orders", json={"symbol": "AAPL"})
        assert response.status_code == 403
        assert "'user'" in response.json()["detail"]
        assert client.post("/api/v1/stage/drafts", json={"symbol": "AAPL"}).status_code == 200
    finally:
        gateway.stop()


def test_set_stage_owner():
    channels = OwnedChannels()
    channels.set_stage("drafts", owner="user")
    with pytest.raises(PermissionError):
        channels.stage_owner("drafts", None)
    assert channels.stage_owner("drafts", {"user": "alice"}) == "alice"
