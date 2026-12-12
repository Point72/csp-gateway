"""``/send`` must not pay for debug logging that is switched off."""

import logging
from types import SimpleNamespace

import pytest
from fastapi import APIRouter, FastAPI
from fastapi.testclient import TestClient

from csp_gateway import GatewayStruct
from csp_gateway.server.web.routes.send import add_send_routes


class _Unprintable(GatewayStruct):
    x: int = 0

    def __repr__(self) -> str:
        raise AssertionError("record formatted")

    __str__ = __repr__


class _Printable(GatewayStruct):
    x: int = 0

    def __repr__(self) -> str:
        return f"<{self.x}>"


class _Channels:
    records = None

    def __init__(self) -> None:
        self.sent = []

    def send(self, field, value, key=None) -> None:
        self.sent.append(value)


def _client(basket: bool, model: type = _Unprintable) -> tuple[TestClient, _Channels]:
    channels = _Channels()
    app = FastAPI()
    app.gateway = SimpleNamespace(channels=channels, channels_model=SimpleNamespace(records="records"))
    router = APIRouter()
    add_send_routes(router, field="records", model=model, subroute_key=str if basket else None)
    app.include_router(router, prefix="/send")
    return TestClient(app, raise_server_exceptions=False), channels


@pytest.mark.parametrize(
    "basket, path, body",
    [
        pytest.param(False, "/send/records", {"x": 1}, id="single"),
        pytest.param(False, "/send/records", [{"x": 1}, {"x": 2}], id="list"),
        pytest.param(True, "/send/records/a", [{"x": 1}], id="basket-key"),
        pytest.param(True, "/send/records", {"a": {"x": 1}}, id="basket"),
    ],
)
def test_send_does_not_format_records_with_debug_off(basket, path, body, caplog):
    client, channels = _client(basket)
    caplog.set_level(logging.INFO, logger="csp_gateway.server.web.routes.send")
    response = client.post(path, json=body)
    assert response.status_code == 200, response.text
    assert channels.sent


def test_send_debug_message_unchanged(caplog):
    client, _ = _client(basket=False, model=_Printable)
    with caplog.at_level(logging.DEBUG, logger="csp_gateway.server.web.routes.send"):
        assert client.post("/send/records", json=[{"x": 1}, {"x": 2}]).status_code == 200
    assert "send: [<1>, <2>]" in [record.getMessage() for record in caplog.records]
