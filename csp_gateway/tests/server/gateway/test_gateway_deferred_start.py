import time
from datetime import UTC, datetime, timedelta

import csp
import httpx2
import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from csp_gateway import Gateway, GatewayClient, GatewaySettings, MountControls, MountRestRoutes, MountWebSocketRoutes
from csp_gateway.server.demo import ExampleGatewayChannels, ExampleModule
from csp_gateway.server.gateway.gateway import _parse_run_time
from csp_gateway.testing import CspDieModule
from csp_gateway.utils import GatewayException, ServerUnknownException


def _gateway(*modules):
    return Gateway(
        settings=GatewaySettings(),
        modules=[ExampleModule(), MountRestRoutes(force_mount_all=True), MountControls(), *modules],
        channels=ExampleGatewayChannels(),
    )


def _wait_for(condition, timeout=10.0):
    deadline = time.monotonic() + timeout
    while not condition():
        if time.monotonic() > deadline:
            pytest.fail("condition not met in time")
        time.sleep(0.05)


def test_routes_unavailable_until_start_request():
    gateway = _gateway()
    gateway.start(rest=True, _in_test=True, defer=True)
    client = TestClient(gateway.web_app.get_fastapi())
    try:
        time.sleep(1.5)
        assert not gateway.running
        response = client.get("/api/v1/last/example")
        assert response.status_code == 503
        assert "engine is running" in response.json()["detail"]
        heartbeat = client.get("/api/v1/controls/heartbeat")
        assert heartbeat.status_code == 503
        assert heartbeat.json()[0]["name"] == "heartbeat"
        assert heartbeat.json()[0]["status"] == "waiting"
        # Routes that don't touch the graph still work
        assert client.get("/api/v1/controls/").json() == ["heartbeat", "shutdown", "start", "stats", "stop"]

        assert client.post("/api/v1/controls/start").json()[0]["status"] == "ok"
        # The reply waits for the graph to run, so a status read right after reflects it
        assert gateway.running
        _wait_for(lambda: client.get("/api/v1/last/example").status_code == 200)
        assert client.post("/api/v1/controls/start").status_code == 409

        assert client.post("/api/v1/controls/stop").json()[0]["status"] == "ok"
        assert not gateway.output.is_alive()
        assert client.get("/api/v1/last/example").status_code == 503
        heartbeat = client.get("/api/v1/controls/heartbeat")
        assert heartbeat.status_code == 503
        assert heartbeat.json()[0]["status"] == "stopped"
        assert client.post("/api/v1/controls/stop").status_code == 409
        assert client.post("/api/v1/controls/start").status_code == 409
        assert gateway._keep_serving()
    finally:
        gateway.stop()


def test_future_starttime_defers_without_flag():
    gateway = _gateway()
    gateway.start(rest=True, _in_test=True, starttime="00:00:01")
    try:
        assert gateway._deferred_start is not None
        assert not gateway.running
        _wait_for(lambda: gateway.running)
        with pytest.raises(GatewayException):
            gateway.start_graph()
    finally:
        gateway.stop()


def test_runtime_counts_from_deferred_start():
    gateway = _gateway()
    gateway.start(rest=True, _in_test=True, starttime=timedelta(seconds=2), endtime=timedelta(seconds=3))
    try:
        _wait_for(lambda: gateway.running)
        started = time.monotonic()
        _wait_for(lambda: not gateway.output.is_alive())
        assert time.monotonic() - started > 1.5
        assert gateway._keep_serving()
    finally:
        gateway.stop()


@pytest.mark.parametrize("defer", [False, True])
def test_past_starttime_starts_immediately(defer):
    gateway = _gateway()
    gateway.start(rest=True, _in_test=True, defer=defer, starttime=datetime.now(UTC) - timedelta(seconds=1))
    try:
        assert gateway._deferred_start is None
        assert gateway.running
    finally:
        gateway.stop()


@pytest.fixture
def local_timezone(monkeypatch, request):
    monkeypatch.setenv("TZ", request.param)
    time.tzset()
    yield
    monkeypatch.undo()
    time.tzset()


@pytest.mark.parametrize("local_timezone", ["America/New_York"], indirect=True)
def test_naive_starttime_is_local_time(local_timezone):
    naive = datetime.now() + timedelta(hours=1)
    gateway = _gateway()
    gateway.start(rest=True, _in_test=True, starttime=naive)  # future, so deferred
    try:
        assert gateway._deferred_start.at.utcoffset() in (timedelta(hours=-5), timedelta(hours=-4))
        assert abs(gateway._deferred_start.at - datetime.now(UTC) - timedelta(hours=1)) < timedelta(minutes=1)
    finally:
        gateway.stop()


@pytest.mark.parametrize("local_timezone", ["Asia/Tokyo", "America/New_York"], indirect=True)
def test_naive_past_starttime_is_local_time(local_timezone):
    # Read as UTC, this would be hours in the future in Tokyo (and the start would hang) or hours earlier in New York
    gateway = _gateway()
    gateway.start(rest=True, _in_test=True, build_timeout=10, starttime=datetime.now() - timedelta(seconds=5))
    try:
        assert gateway._deferred_start is None
        assert gateway.running
    finally:
        gateway.stop()


def test_numeric_strings_are_seconds():
    assert _parse_run_time("30") == timedelta(seconds=30)
    assert _parse_run_time("1.5") == timedelta(seconds=1.5)
    assert _parse_run_time("00:30:00") == timedelta(minutes=30)
    assert _parse_run_time("2026-12-04T09:30:00") == datetime(2026, 12, 4, 9, 30)


def test_shutdown_stops_web_server_kept_up_by_deferred_graph():
    @csp.graph
    def user_graph(channels: ExampleGatewayChannels) -> csp.ts[int]:
        return csp.const(1)

    gateway = _gateway()
    gateway.start(user_graph=user_graph, rest=True, _in_test=True, defer=True)
    gateway.start_graph()
    _wait_for(lambda: gateway.running)
    assert "user_graph" in gateway.stop()
    assert gateway.web_app._uvicorn_server.should_exit


def test_websocket_refused_while_graph_not_running():
    gateway = _gateway(MountWebSocketRoutes())
    gateway.start(rest=True, _in_test=True, defer=True)
    try:
        client = TestClient(gateway.web_app.get_fastapi())
        with pytest.raises(WebSocketDisconnect) as error, client.websocket_connect("/api/v1/stream"):
            pass
        assert error.value.code == 1013
    finally:
        gateway.stop()


def test_client_reports_not_running_heartbeat():
    body = [{"name": "heartbeat", "status": "waiting", "data": {}, "data_str": ""}]
    with pytest.raises(ServerUnknownException, match="waiting"):
        GatewayClient()._handle_response(httpx2.Response(503, json=body), route="controls/heartbeat")


def test_explicit_shutdown_policy_applies_without_deferral():
    gateway = _gateway()
    gateway.start(rest=True, _in_test=True, endtime=timedelta(seconds=1), shutdown_on_graph_exit="never")
    _wait_for(lambda: not gateway.output.is_alive())
    assert gateway._keep_serving()
    gateway.stop()


def test_unknown_shutdown_policy_is_rejected():
    with pytest.raises(ValueError, match="shutdown_on_graph_exit"):
        _gateway().start(rest=True, _in_test=True, shutdown_on_graph_exit="Always")


def test_stop_before_start_cancels_graph():
    gateway = _gateway()
    gateway.start(rest=True, _in_test=True, defer=True)
    gateway.stop_graph()
    _wait_for(lambda: not gateway.output.is_alive())
    assert not gateway.running
    with pytest.raises(GatewayException):
        gateway.start_graph()
    gateway.stop()


def test_shutdown_before_start_does_not_hang():
    gateway = _gateway()
    gateway.start(rest=True, _in_test=True, defer=True, starttime=timedelta(hours=1))
    gateway.stop()
    assert not gateway.output.is_alive()


@pytest.mark.parametrize(("policy", "keep_serving"), [("error", False), ("never", True), ("always", False)])
def test_shutdown_on_graph_exit_after_error(policy, keep_serving):
    gateway = _gateway(CspDieModule())
    gateway.start(rest=True, _in_test=True, defer=True, shutdown_on_graph_exit=policy)
    gateway.start_graph()
    _wait_for(lambda: not gateway.output.is_alive())
    assert gateway._keep_serving() is keep_serving
    if policy == "always":
        # As without deferral, the graph error surfaces on shutdown
        with pytest.raises(RuntimeError):
            gateway.stop()
    else:
        # The error was logged when the graph failed, so shutdown completes (exiting with 1 outside tests)
        gateway.stop()


@pytest.mark.parametrize(("policy", "keep_serving"), [("error", True), ("never", True), ("always", False)])
def test_shutdown_on_graph_exit_after_stop(policy, keep_serving):
    gateway = _gateway()
    gateway.start(rest=True, _in_test=True, defer=True, shutdown_on_graph_exit=policy)
    gateway.start_graph()
    _wait_for(lambda: gateway.running)
    gateway.stop_graph()
    _wait_for(lambda: not gateway.output.is_alive())
    assert gateway._keep_serving() is keep_serving
    gateway.stop()


def test_start_request_without_defer_conflicts():
    gateway = _gateway()
    gateway.start(rest=True, _in_test=True)
    try:
        client = TestClient(gateway.web_app.get_fastapi())
        assert client.post("/api/v1/controls/start").status_code == 409
        assert not gateway._keep_serving()
    finally:
        gateway.stop()


def test_defer_requires_realtime():
    gateway = _gateway()
    with pytest.raises(ValueError, match="realtime"):
        gateway.start(rest=True, _in_test=True, defer=True, realtime=False)


def test_start_and_stop_controls_can_be_unmounted():
    gateway = Gateway(
        settings=GatewaySettings(),
        modules=[ExampleModule(), MountControls(mount_start=False, mount_stop=False)],
        channels=ExampleGatewayChannels(),
    )
    gateway.start(rest=True, _in_test=True, defer=True)
    try:
        client = TestClient(gateway.web_app.get_fastapi())
        assert client.get("/api/v1/controls/").json() == ["heartbeat", "shutdown", "stats"]
        assert client.post("/api/v1/controls/start").status_code in (404, 405)
    finally:
        gateway.stop()
