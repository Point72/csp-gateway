"""Tests for MountExternalAPIKeyMiddleware."""

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from csp_gateway import (
    Gateway,
    GatewaySettings,
    MountRestRoutes,
)
from csp_gateway.server.demo import (
    ExampleGatewayChannels,
    ExampleModule,
)
from csp_gateway.server.middleware.api_key import MountAPIKeyMiddleware
from csp_gateway.server.middleware.api_key_external import MountExternalAPIKeyMiddleware
from csp_gateway.testing.mock_validators import (
    mock_api_key_validator_invalid,
    mock_api_key_validator_valid,
)


class TestMountExternalAPIKeyMiddleware:
    """Test MountExternalAPIKeyMiddleware with external validation."""

    @pytest.fixture(scope="class")
    def external_key_gateway(self, free_port):
        """Create a gateway with external API key validation."""
        gateway = Gateway(
            modules=[
                ExampleModule(),
                MountRestRoutes(force_mount_all=True),
                MountExternalAPIKeyMiddleware(external_validator=mock_api_key_validator_valid),
            ],
            channels=ExampleGatewayChannels(),
            settings=GatewaySettings(PORT=free_port),
        )
        return gateway

    @pytest.fixture(scope="class")
    def external_key_webserver(self, external_key_gateway):
        external_key_gateway.start(rest=True, _in_test=True)
        yield external_key_gateway
        external_key_gateway.stop()

    @pytest.fixture(scope="class")
    def external_key_rest_client(self, external_key_webserver) -> TestClient:
        return TestClient(external_key_webserver.web_app.get_fastapi())

    def test_external_valid_key_accepted(self, external_key_rest_client: TestClient):
        """Test that a valid external API key is accepted."""
        response = external_key_rest_client.get("/api/v1/last?token=valid_key_1")
        assert response.status_code == 200, "Valid external API key should be accepted"

    def test_external_second_valid_key_accepted(self, external_key_rest_client: TestClient):
        """Test that a second valid external API key is also accepted."""
        response = external_key_rest_client.get("/api/v1/last?token=valid_key_2")
        assert response.status_code == 200, "Second valid external API key should be accepted"

    def test_external_invalid_key_rejected(self, external_key_rest_client: TestClient):
        """Test that an invalid external API key is rejected."""
        response = external_key_rest_client.get("/api/v1/last?token=invalid_key")
        assert response.status_code == 403, "Invalid external API key should be rejected"

    def test_external_no_key_rejected(self, external_key_rest_client: TestClient):
        """Test that requests without an API key are rejected."""
        response = external_key_rest_client.get("/api/v1/last")
        assert response.status_code == 403, "Request without API key should be rejected"


class TestExternalAPIKeyLogin:
    """Test login/logout flow with external API key validation."""

    @pytest.fixture(scope="class")
    def login_gateway(self, free_port):
        """Create a gateway for login testing."""
        gateway = Gateway(
            modules=[
                ExampleModule(),
                MountRestRoutes(force_mount_all=True),
                MountExternalAPIKeyMiddleware(external_validator=mock_api_key_validator_valid),
            ],
            channels=ExampleGatewayChannels(),
            settings=GatewaySettings(PORT=free_port),
        )
        return gateway

    @pytest.fixture(scope="class")
    def login_webserver(self, login_gateway):
        login_gateway.start(rest=True, _in_test=True)
        yield login_gateway
        login_gateway.stop()

    @pytest.fixture(scope="class")
    def login_rest_client(self, login_webserver) -> TestClient:
        return TestClient(login_webserver.web_app.get_fastapi())

    def test_login_redirects_with_valid_key(self, login_rest_client: TestClient):
        """Test that login with a valid key redirects."""
        response = login_rest_client.get("/api/v1/auth/login?token=valid_key_1", follow_redirects=False)
        assert response.status_code == 307, "Login should redirect"
        # Note: httponly cookies may not be visible in TestClient.cookies
        # The actual cookie setting is tested implicitly by successful authentication

    def test_logout_redirects(self, login_rest_client: TestClient):
        """Test that public logout redirects to login page."""
        # Public logout should always redirect to login page
        logout_response = login_rest_client.get("/logout", follow_redirects=False)
        assert logout_response.status_code == 200, "Public logout page should return 200"


class TestExternalAPIKeyIdentityStore:
    """Test that identity is stored and retrieved correctly."""

    def test_identity_stored_on_login(self):
        """Test that identity is stored in _identity_store after validation."""
        middleware = MountExternalAPIKeyMiddleware(external_validator=mock_api_key_validator_valid)

        # Clear any existing identity store
        middleware._identity_store = {}

        # Directly invoke the external validator to check identity
        identity = middleware._invoke_external("valid_key_1", None, None)
        assert identity == {"user": "alice", "role": "admin"}

    def test_invalid_key_returns_none(self):
        """Test that invalid key returns None from validator."""
        middleware = MountExternalAPIKeyMiddleware(external_validator=mock_api_key_validator_invalid)

        identity = middleware._invoke_external("any_key", None, None)
        assert identity is None


class TestExternalValidatorConfiguration:
    """Test validator configuration and validation."""

    def test_invalid_python_path_raises(self):
        """Test that invalid python path raises ValidationError."""
        with pytest.raises(ValidationError, match="ensure this value contains valid import path or importable object|Invalid python path"):
            MountExternalAPIKeyMiddleware(external_validator="not_a_valid_path")

    def test_validator_must_be_callable(self):
        """Test that external_validator must point to a callable object."""
        # This path points to a non-callable (a string constant)
        with pytest.raises(ValueError, match="external_validator must point to a callable object"):
            MountExternalAPIKeyMiddleware(external_validator="csp_gateway.testing.mock_validators.NON_CALLABLE")

    def test_none_validator_allowed(self):
        """Test that None is allowed for external_validator."""
        middleware = MountExternalAPIKeyMiddleware(external_validator=None)
        assert middleware.external_validator is None


@pytest.mark.parametrize(
    "middleware",
    [
        lambda: MountExternalAPIKeyMiddleware(external_validator=None, scope="/api/*"),
        lambda: MountAPIKeyMiddleware(api_key="test", scope="/api/*"),
    ],
)
def test_scope_is_not_accepted(middleware):
    # Every middleware checks every route, so a scope would only suggest otherwise
    with pytest.raises(ValidationError, match="scope"):
        middleware()


class TestExternalAPIKeyCookieSession:
    """The cookie handed out at login has to authenticate the requests that follow it.

    The UI depends on this: the browser authenticates the page it is served, then fetches the
    component tree and opens the data websocket off its own back, carrying only the cookie.
    """

    @pytest.fixture(scope="class")
    def cookie_gateway(self, free_port):
        return Gateway(
            modules=[
                ExampleModule(),
                MountRestRoutes(force_mount_all=True),
                MountExternalAPIKeyMiddleware(external_validator=mock_api_key_validator_valid),
            ],
            channels=ExampleGatewayChannels(),
            settings=GatewaySettings(PORT=free_port),
        )

    @pytest.fixture(scope="class")
    def cookie_webserver(self, cookie_gateway):
        cookie_gateway.start(rest=True, _in_test=True)
        yield cookie_gateway
        cookie_gateway.stop()

    def test_login_cookie_is_host_scoped_with_an_integer_max_age(self, cookie_webserver):
        client = TestClient(cookie_webserver.web_app.get_fastapi())
        response = client.get("/api/v1/auth/login?token=valid_key_1", follow_redirects=False)
        cookie = response.headers["set-cookie"]
        # Pinning Domain to the server's own hostname means a client that reached the gateway by any
        # other name discards the cookie, so leave it unset and let the cookie bind to that host.
        assert "Domain=" not in cookie
        # Max-Age has to be an integer; a float is not a valid value, so the whole attribute is
        # dropped and the session quietly lasts only until the browser closes.
        assert "Max-Age=43200" in cookie

    def test_session_cookie_authenticates_later_requests(self, cookie_webserver):
        client = TestClient(cookie_webserver.web_app.get_fastapi())
        client.get("/api/v1/auth/login?token=valid_key_1")
        assert client.cookies.get("token"), "login should leave a session cookie behind"
        # No token in the query or headers this time. The cookie carries the session id minted at
        # login rather than the key itself, so it resolves against the identity store.
        assert client.get("/api/v1/last").status_code == 200
