import logging
import time

import csp
import pytest
from csp import ts
from fastapi.testclient import TestClient

from csp_gateway import Gateway, GatewayChannels, GatewayModule, GatewaySettings, GatewayStruct, MountRestRoutes
from csp_gateway.utils.struct import disable_weak_lookup, enable_weak_lookup


class Keyed(GatewayStruct):
    key: str = ""
    value: int = 0


class KeyedChannels(GatewayChannels):
    keyed: ts[Keyed] = None


class KeyedModule(GatewayModule):
    def connect(self, channels: KeyedChannels) -> None:
        channels.set_channel(KeyedChannels.keyed, csp.null_ts(Keyed))
        channels.add_send_channel(KeyedChannels.keyed)
        channels.set_state(KeyedChannels.keyed, "key")


@pytest.fixture(params=[False, True], ids=["strong", "weak"])
def client(request, free_port, caplog):
    # Pytest's log capture keeps every record logged during a test, and with it the payload `/send` logs at debug level.
    caplog.set_level(logging.INFO, logger="csp_gateway.server.web.routes.send")
    if request.param:
        enable_weak_lookup()
    gateway = Gateway(
        modules=[KeyedModule(), MountRestRoutes(force_mount_all=True)], channels=KeyedChannels(), settings=GatewaySettings(PORT=free_port)
    )
    try:
        gateway.start(rest=True, _in_test=True)
        yield request.param, TestClient(gateway.web_app.get_fastapi())
        gateway.stop()
    finally:
        disable_weak_lookup()


def _send(client, value):
    sent = client.post("/api/v1/send/keyed", json=[{"key": "a", "value": value}]).json()[0]
    deadline = time.time() + 10
    while client.get("/api/v1/last/keyed").json() != [sent]:
        assert time.time() < deadline, "record never ticked"
        time.sleep(0.01)
    return sent


def test_lookup_of_record_replaced_in_state(client):
    weak, client = client
    first = _send(client, 1)
    second = _send(client, 2)

    # The record the state holds resolves either way
    assert client.get(f"/api/v1/lookup/keyed/{second['id']}").json() == [second]
    assert client.get(f"/api/v1/lookup/id/{second['id']}").json() == [second]

    # The record it replaced resolves only while the registry holds every record
    deadline = time.time() + 10
    while weak and client.get(f"/api/v1/lookup/id/{first['id']}").status_code != 404:
        assert time.time() < deadline, "replaced record still resolves"
        time.sleep(0.01)
    by_class = client.get(f"/api/v1/lookup/keyed/{first['id']}").json()
    by_id = client.get(f"/api/v1/lookup/id/{first['id']}")
    if weak:
        assert by_class == []
        assert by_id.status_code == 404
    else:
        assert by_class == [first]
        assert by_id.json() == [first]
