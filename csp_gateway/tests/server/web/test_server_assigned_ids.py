"""Records arriving from clients get server-assigned ids, and do not replace other records in lookup."""

import pytest
from fastapi.testclient import TestClient
from pydantic import TypeAdapter

from csp_gateway import Gateway, GatewaySettings, MountRestRoutes, MountWebSocketRoutes
from csp_gateway.server.demo import ExampleGatewayChannels, ExampleModule
from csp_gateway.server.demo.omnibus import ExampleData
from csp_gateway.utils.struct.base import global_lookup, incoming, register_lookup, validate_incoming


@pytest.fixture
def existing() -> ExampleData:
    return ExampleData(x=1, y="existing")


class TestIncoming:
    def test_new_records_get_server_ids(self, existing):
        record = validate_incoming(ExampleData, {"id": existing.id, "timestamp": "2020-01-01T00:00:00", "x": 2})
        assert record.id != existing.id
        assert record.timestamp.year != 2020
        assert global_lookup(existing.id) is existing
        assert global_lookup(record.id) is None
        register_lookup(record)
        assert global_lookup(record.id) is record

    def test_keys_keep_their_id(self, existing):
        key = validate_incoming(ExampleData, {"id": existing.id, "x": 3}, "key")
        assert key.id == existing.id
        assert global_lookup(existing.id) is existing

    def test_lists_and_dicts(self, existing):
        records = TypeAdapter(incoming(list[ExampleData])).validate_python([{"id": existing.id, "x": 4}, {"x": 5}])
        assert all(record.id != existing.id for record in records)
        register_lookup({"a": records})
        assert all(global_lookup(record.id) is record for record in records)


@pytest.fixture(scope="module")
def client(free_port_module):
    gateway = Gateway(
        modules=[ExampleModule(), MountRestRoutes(force_mount_all=True), MountWebSocketRoutes()],
        channels=ExampleGatewayChannels(),
        settings=GatewaySettings(PORT=free_port_module),
    )
    gateway.start(rest=True, _in_test=True)
    try:
        yield TestClient(gateway.web_app.get_fastapi())
    finally:
        gateway.stop()


@pytest.fixture(scope="module")
def free_port_module():
    import socket

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("", 0))
        return s.getsockname()[1]


class TestRoutes:
    def test_send(self, client, existing):
        sent = client.post("/api/v1/send/example", json={"id": existing.id, "x": 7}).json()[0]
        assert sent["id"] != existing.id
        assert global_lookup(existing.id) is existing
        assert global_lookup(sent["id"]).x == 7

    def test_send_basket(self, client, existing):
        sent = client.post("/api/v1/send/basket", json={"A": {"id": existing.id, "x": 8}}).json()[0]
        assert sent["id"] != existing.id
        assert global_lookup(existing.id) is existing

    def test_websocket_send(self, client, existing):
        with client.websocket_connect("/api/v1/stream") as websocket:
            websocket.send_json({"action": "send", "channel": "example", "data": {"id": existing.id, "x": 9, "y": "ws"}})
        assert global_lookup(existing.id) is existing

    def test_stage(self, client, existing):
        added = client.post("/api/v1/stage/example_with_stage", json={"id": existing.id, "x": 10}).json()
        staged = next(record for records in added.values() for record in records)
        assert staged["id"] != existing.id
        assert global_lookup(existing.id) is existing
        # Removing names the staged record by its id, without replacing what lookup returns for it
        assert client.request("DELETE", "/api/v1/stage/example_with_stage?id=", json={"id": staged["id"], "x": 99}).status_code == 200
        assert global_lookup(staged["id"]).x == 10
        assert not any(client.put("/api/v1/stage/example_with_stage").json().values())
