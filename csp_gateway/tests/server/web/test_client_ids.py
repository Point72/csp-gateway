"""Records from clients keep their ids, but are registered for lookup only once accepted, and never over another."""

import socket

import pytest
from fastapi.testclient import TestClient
from pydantic import TypeAdapter

from csp_gateway import Gateway, GatewaySettings, MountRestRoutes, MountWebSocketRoutes
from csp_gateway.server.demo import ExampleGatewayChannels, ExampleModule
from csp_gateway.server.demo.omnibus import ExampleData
from csp_gateway.utils import LookupConflict
from csp_gateway.utils.struct.base import claim_lookup, global_lookup, incoming, validate_incoming


@pytest.fixture
def existing() -> ExampleData:
    return ExampleData(x=1, y="existing")


class TestClaimLookup:
    def test_validation_does_not_register(self, existing):
        record = validate_incoming(ExampleData, {"id": "client-1", "timestamp": "2020-01-01T00:00:00", "x": 2})
        assert record.id == "client-1"
        assert record.timestamp.year == 2020
        assert global_lookup("client-1") is None
        # Nor does naming an existing record replace it
        key = validate_incoming(ExampleData, {"id": existing.id, "x": 3})
        assert key.id == existing.id
        assert global_lookup(existing.id) is existing

    def test_claim_registers(self):
        record = validate_incoming(ExampleData, {"id": "client-2", "x": 2})
        with claim_lookup(record):
            pass
        assert global_lookup("client-2") is record

    def test_conflict(self, existing):
        records = TypeAdapter(incoming(list[ExampleData])).validate_python([{"id": "client-3", "x": 4}, {"id": existing.id, "x": 5}])
        with pytest.raises(LookupConflict, match=existing.id), claim_lookup(records):
            pass
        # Nothing was registered, and the existing record stays
        assert global_lookup("client-3") is None
        assert global_lookup(existing.id) is existing

    def test_duplicate_in_request(self):
        records = TypeAdapter(incoming(list[ExampleData])).validate_python([{"id": "client-4", "x": 4}, {"id": "client-4", "x": 5}])
        with pytest.raises(LookupConflict), claim_lookup(records):
            pass
        assert global_lookup("client-4") is None

    def test_rejection_releases(self):
        record = validate_incoming(ExampleData, {"id": "client-5", "x": 2})
        with pytest.raises(RuntimeError), claim_lookup({"key": [record]}):
            assert global_lookup("client-5") is record
            raise RuntimeError("rejected")
        assert global_lookup("client-5") is None


@pytest.fixture(scope="module")
def client():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("", 0))
        port = s.getsockname()[1]
    gateway = Gateway(
        modules=[ExampleModule(), MountRestRoutes(force_mount_all=True), MountWebSocketRoutes()],
        channels=ExampleGatewayChannels(),
        settings=GatewaySettings(PORT=port),
    )
    gateway.start(rest=True, _in_test=True)
    try:
        yield TestClient(gateway.web_app.get_fastapi())
    finally:
        gateway.stop()


class TestRoutes:
    def test_send_keeps_client_id(self, client):
        sent = client.post("/api/v1/send/example", json={"id": "route-1", "x": 7}).json()[0]
        assert sent["id"] == "route-1"
        assert global_lookup("route-1").x == 7

    def test_send_conflict(self, client, existing):
        response = client.post("/api/v1/send/example", json=[{"id": "route-2", "x": 8}, {"id": existing.id, "x": 8}])
        assert response.status_code == 409
        assert existing.id in response.json()["detail"]
        assert global_lookup(existing.id) is existing
        assert global_lookup("route-2") is None

    def test_send_basket_conflict(self, client, existing):
        assert client.post("/api/v1/send/basket", json={"A": {"id": existing.id, "x": 8}}).status_code == 409
        assert global_lookup(existing.id) is existing

    def test_websocket_send_conflict(self, client, existing):
        with client.websocket_connect("/api/v1/stream") as websocket:
            websocket.send_json({"action": "send", "channel": "example", "data": {"id": existing.id, "x": 9, "y": "ws"}})
            websocket.send_json({"action": "send", "channel": "example", "data": {"id": "route-3", "x": 9, "y": "ws"}})
        assert global_lookup(existing.id) is existing
        assert global_lookup("route-3").y == "ws"

    def test_stage(self, client, existing):
        assert client.post("/api/v1/stage/example_with_stage", json={"id": existing.id, "x": 10}).status_code == 409
        # A stage add that fails leaves nothing registered
        assert client.post("/api/v1/stage/example_with_stage?id=missing", json={"id": "route-4", "x": 10}).status_code == 400
        assert global_lookup("route-4") is None
        added = client.post("/api/v1/stage/example_with_stage", json={"id": "route-5", "x": 10}).json()
        assert [record["id"] for records in added.values() for record in records] == ["route-5"]
        # Removing names the staged record by its id, without replacing what lookup returns for it
        assert client.request("DELETE", "/api/v1/stage/example_with_stage?id=", json={"id": "route-5", "x": 99}).status_code == 200
        assert global_lookup("route-5").x == 10
