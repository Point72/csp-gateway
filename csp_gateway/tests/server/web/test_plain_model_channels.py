"""Channels that carry plain pydantic models rather than `GatewayStruct`."""

import time
import warnings

import csp
import pytest
from csp import ts
from fastapi.testclient import TestClient
from pydantic import BaseModel

from csp_gateway import (
    ChannelSelection,
    Gateway,
    GatewayChannels,
    GatewayModule,
    GatewaySettings,
    MountRestRoutes,
    MountWebSocketRoutes,
)
from csp_gateway.server.middleware.api_key_external import MountExternalAPIKeyMiddleware
from csp_gateway.server.middleware.auth_filter import AuthFilterMiddleware
from csp_gateway.testing.mock_validators import mock_api_key_validator_by_user


class Note(BaseModel):
    id: str | None = None
    user: str = ""
    text: str = ""


class RawNote(csp.Struct):
    id: str
    user: str
    text: str


class NoteChannels(GatewayChannels):
    notes: ts[Note] = None
    batches: ts[list[Note]] = None
    raw: ts[RawNote] = None


class NoteModule(GatewayModule):
    def connect(self, channels: NoteChannels) -> None:
        channels.set_channel("notes", csp.null_ts(Note))
        channels.set_channel("batches", csp.null_ts(list[Note]))
        channels.add_send_channel("notes")
        channels.add_send_channel("batches")
        channels.set_channel("raw", csp.null_ts(RawNote))
        channels.add_send_channel("raw")


def _start(gateway: Gateway):
    gateway.start(rest=True, _in_test=True)
    try:
        yield TestClient(gateway.web_app.get_fastapi())
    finally:
        gateway.stop()


def _wait_for_last(client: TestClient, path: str) -> list:
    for _ in range(50):
        data = client.get(path).json()
        if data:
            return data
        time.sleep(0.1)
    raise AssertionError(f"nothing arrived on {path}")


@pytest.fixture
def client(free_port):
    gateway = Gateway(
        modules=[NoteModule(), MountRestRoutes(force_mount_all=True), MountWebSocketRoutes()],
        channels=NoteChannels(),
        settings=GatewaySettings(PORT=free_port),
    )
    yield from _start(gateway)


def test_declaring_a_plain_model_channel_does_not_warn():
    with warnings.catch_warnings():
        warnings.simplefilter("error")

        class Declared(GatewayChannels):
            notes: ts[Note] = None
            batches: ts[list[Note]] = None


@pytest.mark.parametrize(
    "channel,data,expected",
    [
        ("notes", {"id": "w1", "user": "alice", "text": "hi"}, [{"id": "w1", "user": "alice", "text": "hi"}]),
        ("batches", [{"id": "w2", "user": "alice", "text": "a"}], [{"id": "w2", "user": "alice", "text": "a"}]),
    ],
)
def test_websocket_send(client: TestClient, channel, data, expected):
    with client.websocket_connect("/api/v1/stream") as websocket:
        websocket.send_json({"action": "send", "channel": channel, "data": data})
    assert _wait_for_last(client, f"/api/v1/last/{channel}") == expected


def test_channels_without_lookup_get_no_lookup_route(client: TestClient):
    # Plain models are not registered for lookup, so there is nothing to look up
    assert client.get("/api/v1/lookup/notes/w1").status_code == 404
    assert "notes" not in client.get("/api/v1/lookup/").json()


@pytest.fixture
def filtered_client(free_port):
    gateway = Gateway(
        modules=[
            NoteModule(),
            MountRestRoutes(force_mount_all=True),
            MountExternalAPIKeyMiddleware(external_validator=mock_api_key_validator_by_user),
            AuthFilterMiddleware(filter_fields=["user"], identity_cache_channels=ChannelSelection(include=["notes", "raw"])),
        ],
        channels=NoteChannels(),
        settings=GatewaySettings(PORT=free_port),
    )
    yield from _start(gateway)


@pytest.mark.parametrize("channel", ["notes", "raw"])
def test_auth_filter_serves_cached_records(filtered_client: TestClient, channel):
    note = {"id": "f1", "user": "alice", "text": "hi"}
    assert filtered_client.post(f"/api/v1/send/{channel}?token=alice_key", json=note).status_code == 200
    assert _wait_for_last(filtered_client, f"/api/v1/last/{channel}?token=alice_key") == [note]
    assert filtered_client.get(f"/api/v1/last/{channel}?token=bob_key").json() == []
