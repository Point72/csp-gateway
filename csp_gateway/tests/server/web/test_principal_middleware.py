"""`MountPrincipalMiddleware` resolves API keys and sessions to principals."""

from datetime import UTC, datetime, timedelta
from typing import Annotated

import csp
import pytest
from csp import ts
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from csp_gateway import Gateway, GatewayChannels, GatewayModule, GatewaySettings, GatewayStruct, MountRestRoutes, MountWebSocketRoutes, Stage
from csp_gateway.server.middleware.principal import MountPrincipalMiddleware
from csp_gateway.server.middleware.principals import ApiKey, Principal, PrincipalStore


class Order(GatewayStruct):
    symbol: str = ""


class OwnedChannels(GatewayChannels):
    orders: Annotated[ts[Order], Stage(owner="id")] = None


class OrdersModule(GatewayModule):
    def connect(self, channels: OwnedChannels) -> None:
        channels.set_channel(OwnedChannels.orders, csp.null_ts(Order))


def _middleware() -> MountPrincipalMiddleware:
    return MountPrincipalMiddleware(
        store=PrincipalStore(
            principals=[Principal(id="alice", attributes={"user": "alice"}), Principal(id="svc", kind="service")],
            api_keys=[ApiKey(principal_id="alice", token="alice-token")],
        )
    )


@pytest.fixture(scope="class")
def gateway(free_port):
    gateway = Gateway(
        modules=[OrdersModule(), MountRestRoutes(force_mount_all=True), MountWebSocketRoutes(), _middleware()],
        channels=OwnedChannels(),
        settings=GatewaySettings(PORT=free_port),
    )
    gateway.start(rest=True, _in_test=True)
    try:
        yield gateway
    finally:
        gateway.stop()


@pytest.fixture
def client(gateway):
    return TestClient(gateway.web_app.get_fastapi())


@pytest.fixture
def middleware(gateway) -> MountPrincipalMiddleware:
    return next(module for module in gateway.modules if isinstance(module, MountPrincipalMiddleware))


def _login(client, token) -> str:
    response = client.get(f"/api/v1/auth/login?token={token}", follow_redirects=False)
    assert response.status_code in (302, 303, 307), response.text
    return response.cookies["token"]


class TestPrincipalMiddleware:
    def test_no_credentials_rejected(self, client):
        assert client.get("/api/v1/auth/whoami").status_code == 403
        assert client.get("/api/v1/stage/orders").status_code == 403

    def test_header_and_query_tokens(self, client):
        for response in (
            client.get("/api/v1/auth/whoami", headers={"token": "alice-token"}),
            client.get("/api/v1/auth/whoami?token=alice-token"),
        ):
            assert response.status_code == 200
            assert response.json()["id"] == "alice"
            assert response.json()["user"] == "alice"
        assert client.get("/api/v1/auth/whoami?token=wrong").status_code == 403

    def test_login_session_cookie(self, client, gateway):
        session = _login(client, "alice-token")
        assert session != "alice-token"
        fresh = TestClient(gateway.web_app.get_fastapi(), cookies={"token": session})
        assert fresh.get("/api/v1/auth/whoami").json()["id"] == "alice"

    def test_login_with_bad_token(self, client):
        response = client.get("/api/v1/auth/login?token=wrong", follow_redirects=False)
        assert response.status_code == 403
        assert "token" not in response.cookies

    def test_session_dies_with_key(self, client, gateway, middleware):
        key, token = middleware.store.create_key("svc")
        session = _login(client, token)
        fresh = TestClient(gateway.web_app.get_fastapi(), cookies={"token": session})
        assert fresh.get("/api/v1/auth/whoami").json()["id"] == "svc"
        middleware.store.revoke_key(key.key_id)
        assert fresh.get("/api/v1/auth/whoami").status_code == 403

    def test_session_dies_with_expiry(self, client, gateway, middleware):
        key, token = middleware.store.create_key("svc", expires=datetime.now(UTC) + timedelta(hours=1))
        fresh = TestClient(gateway.web_app.get_fastapi(), cookies={"token": _login(client, token)})
        assert fresh.get("/api/v1/auth/whoami").status_code == 200
        middleware.store._keys[key.key_id].expires = datetime.now(UTC) - timedelta(seconds=1)
        assert fresh.get("/api/v1/auth/whoami").status_code == 403

    def test_session_dies_with_principal(self, client, gateway, middleware):
        middleware.store.add_principal(Principal(id="temp"))
        _, token = middleware.store.create_key("temp")
        fresh = TestClient(gateway.web_app.get_fastapi(), cookies={"token": _login(client, token)})
        assert fresh.get("/api/v1/auth/whoami").status_code == 200
        middleware.store.remove_principal("temp")
        assert fresh.get("/api/v1/auth/whoami").status_code == 403

    def test_login_again_replaces_session(self, gateway, middleware):
        browser = TestClient(gateway.web_app.get_fastapi())
        first = _login(browser, "alice-token")
        browser.cookies.set("token", first)
        count = len(middleware._sessions)
        second = _login(browser, "alice-token")
        assert second != first
        assert len(middleware._sessions) == count
        assert first not in middleware._sessions

    def test_static_api_key_unused(self, middleware):
        assert middleware.api_key is None
        assert "api_key" not in middleware.model_dump()

    def test_logout_clears_session(self, client, gateway):
        session = _login(client, "alice-token")
        fresh = TestClient(gateway.web_app.get_fastapi(), cookies={"token": session})
        fresh.get("/api/v1/auth/logout", follow_redirects=False)
        stale = TestClient(gateway.web_app.get_fastapi(), cookies={"token": session})
        assert stale.get("/api/v1/auth/whoami").status_code == 403

    def test_header_requests_create_no_sessions(self, client, middleware):
        before = len(middleware._sessions)
        for _ in range(50):
            assert client.get("/api/v1/auth/whoami", headers={"token": "alice-token"}).status_code == 200
        assert len(middleware._sessions) == before

    def test_whoami_has_no_secrets(self, client):
        response = client.get("/api/v1/auth/whoami?token=alice-token")
        assert "hash" not in response.json()
        assert "token" not in response.json()
        assert "alice-token" not in response.text

    @pytest.mark.asyncio
    async def test_identity_for_auth_filter(self, middleware):
        identity = await middleware.get_identity_from_credentials(headers={"token": "alice-token"})
        assert identity["id"] == "alice"
        assert await middleware.get_identity_from_credentials(headers={"token": "wrong"}) is None
        assert await middleware.get_identity_from_credentials(cookies={"token": "not-a-session"}) is None

    def test_stage_owner_uses_principal(self, client, middleware):
        _, svc_token = middleware.store.create_key("svc")
        response = client.post("/api/v1/stage/orders?token=alice-token", json={"symbol": "AAPL"})
        assert response.status_code == 200, response.text
        alice_area = next(iter(response.json()))
        assert alice_area in client.get("/api/v1/stage/orders?token=alice-token").json()
        assert alice_area not in client.get(f"/api/v1/stage/orders?token={svc_token}").json()

    def test_websocket(self, client):
        with pytest.raises(WebSocketDisconnect), client.websocket_connect("/api/v1/stream"):
            pass
        # Entering the block means the connection was accepted
        with client.websocket_connect("/api/v1/stream?token=alice-token"):
            pass


@pytest.fixture
def ui_client(free_port):
    gateway = Gateway(
        modules=[OrdersModule(), MountRestRoutes(force_mount_all=True), _middleware()],
        channels=OwnedChannels(),
        settings=GatewaySettings(PORT=free_port, UI_PROVIDER="spaday"),
    )
    gateway.start(rest=True, ui=True, _in_test=True)
    try:
        yield TestClient(gateway.web_app.get_fastapi())
    finally:
        gateway.stop()


def test_browser_redirect_carries_next(ui_client):
    response = ui_client.get("/?view=orders", follow_redirects=False)
    assert response.status_code == 307
    location = response.headers["location"]
    assert location.startswith("/login?")
    assert "next=%2F%3Fview%3Dorders" in location


def test_browser_redirect_drops_token_from_next(ui_client):
    response = ui_client.get("/?view=x&token=wrong", follow_redirects=False)
    assert "next=%2F%3Fview%3Dx" in response.headers["location"]
    assert "wrong" not in response.headers["location"]


def test_login_page_form_carries_next(ui_client):
    page = ui_client.get("/login?next=/%3Fview%3Dx").text
    assert '"next"' in page


def test_token_login_returns_to_next(client):
    response = client.get("/api/v1/auth/login?token=alice-token&next=/%3Fview%3Dx", follow_redirects=False)
    assert response.headers["location"] == "/?view=x"


@pytest.mark.parametrize("target", ["https://evil.example", "//evil.example", "/\\evil.example", "evil"])
def test_unsafe_next_falls_back_to_root(client, target):
    response = client.get("/api/v1/auth/login", params={"token": "alice-token", "next": target}, follow_redirects=False)
    assert response.headers["location"] == "/"


def test_api_request_still_json_403(ui_client):
    response = ui_client.get("/api/v1/auth/whoami", follow_redirects=False)
    assert response.status_code == 403
    assert response.json()["status_code"] == 403
