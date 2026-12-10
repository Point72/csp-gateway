"""`MountPrincipalMiddleware` signs people in with an OIDC provider."""

import base64
import hashlib
import logging
from secrets import token_urlsafe
from types import SimpleNamespace
from urllib.parse import parse_qs, urlparse

import httpx2
import pytest
from fastapi.testclient import TestClient

from csp_gateway import Gateway, GatewayChannels, GatewaySettings, MountRestRoutes
from csp_gateway.server.middleware.oidc_login import OidcLogin
from csp_gateway.server.middleware.principal import MountPrincipalMiddleware
from csp_gateway.server.middleware.principals import OidcSubject, Principal, PrincipalStore
from csp_gateway.server.web import GatewayWebApp

ISSUER = "https://auth.example.com"


class FakeProvider:
    """An OIDC provider that issues a code for whichever claims a test signs in with."""

    def __init__(self):
        self.codes: dict[str, tuple[str, str, dict]] = {}
        self.tokens: dict[str, dict] = {}
        self.discoveries = 0
        self.fail_token = False

    def issue(self, authorize_url: str, claims: dict) -> tuple[str, str]:
        query = parse_qs(urlparse(authorize_url).query)
        code = token_urlsafe(8)
        self.codes[code] = (query["code_challenge"][0], query["redirect_uri"][0], claims)
        return code, query["state"][0]

    def handle(self, request: httpx2.Request) -> httpx2.Response:
        path = request.url.path
        if path == "/.well-known/openid-configuration":
            self.discoveries += 1
            return httpx2.Response(
                200,
                json={
                    "issuer": ISSUER,
                    "authorization_endpoint": f"{ISSUER}/authorize",
                    "token_endpoint": f"{ISSUER}/token",
                    "userinfo_endpoint": f"{ISSUER}/userinfo",
                },
            )
        if path == "/token":
            form = parse_qs(request.content.decode())
            challenge, redirect_uri, claims = self.codes.pop(form["code"][0], (None, None, None))
            verifier = form["code_verifier"][0].encode()
            expected = base64.urlsafe_b64encode(hashlib.sha256(verifier).digest()).rstrip(b"=").decode()
            if self.fail_token or challenge != expected or redirect_uri != form["redirect_uri"][0] or form["client_secret"] != ["shh"]:
                return httpx2.Response(400, json={"error": "invalid_grant"})
            token = token_urlsafe(8)
            self.tokens[token] = claims
            return httpx2.Response(200, json={"access_token": token, "token_type": "Bearer"})
        if path == "/userinfo":
            claims = self.tokens.get(request.headers["Authorization"].removeprefix("Bearer "))
            return httpx2.Response(200, json=claims) if claims is not None else httpx2.Response(401)
        return httpx2.Response(404)


@pytest.fixture(scope="class")
def provider():
    return FakeProvider()


@pytest.fixture(scope="class")
def gateway(free_port, provider):
    oidc = OidcLogin(issuer=ISSUER, client_id="gateway", client_secret="shh", groups_claim="groups")
    object.__setattr__(oidc, "_client", lambda: httpx2.AsyncClient(transport=httpx2.MockTransport(provider.handle)))
    middleware = MountPrincipalMiddleware(
        store=PrincipalStore(
            principals=[
                Principal(id="alice", groups=["ops"], oidc_subjects=[OidcSubject(issuer=ISSUER, subject="alice-sub")]),
                Principal(id="bob"),
            ]
        ),
        oidc=oidc,
    )
    gateway = Gateway(
        modules=[MountRestRoutes(force_mount_all=True), middleware], channels=GatewayChannels(), settings=GatewaySettings(PORT=free_port)
    )
    gateway.start(rest=True, _in_test=True)
    try:
        yield gateway
    finally:
        gateway.stop()


@pytest.fixture
def middleware(gateway) -> MountPrincipalMiddleware:
    return next(module for module in gateway.modules if isinstance(module, MountPrincipalMiddleware))


@pytest.fixture
def browser(gateway):
    return TestClient(gateway.web_app.get_fastapi())


@pytest.fixture
def create_principals(middleware):
    middleware.oidc.create_principals = True
    yield
    middleware.oidc.create_principals = False


def _start(browser) -> str:
    response = browser.get("/login/oidc", follow_redirects=False)
    assert response.status_code == 307, response.text
    return response.headers["location"]


def _sign_in(browser, provider, claims: dict):
    code, state = provider.issue(_start(browser), claims)
    return browser.get(f"/login/oidc/callback?code={code}&state={state}", follow_redirects=False)


def _refused(response) -> bool:
    # Browsers are shown the login page rather than a bare 403, so check that no session was started
    return response.headers.get("location") != "/" and "token=" not in response.headers.get("set-cookie", "")


def _whoami(browser):
    return browser.get("/api/v1/auth/whoami")


class TestOidcSignIn:
    def test_start_redirects_to_provider(self, browser):
        location = _start(browser)
        assert location.startswith(f"{ISSUER}/authorize?")
        query = parse_qs(urlparse(location).query)
        assert query["client_id"] == ["gateway"]
        assert query["response_type"] == ["code"]
        assert query["code_challenge_method"] == ["S256"]
        assert query["redirect_uri"] == ["http://testserver/login/oidc/callback"]
        assert query["scope"] == ["openid profile email"]
        assert len(query["state"][0]) >= 32
        assert browser.cookies["token_oidc"].startswith(query["state"][0] + ".")

    def test_linked_user_signs_in(self, browser, provider):
        response = _sign_in(browser, provider, {"sub": "alice-sub"})
        assert response.status_code == 307
        assert response.headers["location"] == "/"
        assert "token_oidc" not in browser.cookies
        identity = _whoami(browser).json()
        assert identity["id"] == "alice"
        assert identity["groups"] == ["ops"]

    def test_discovery_is_cached(self, browser, provider):
        _sign_in(browser, provider, {"sub": "alice-sub"})
        before = provider.discoveries
        _sign_in(browser, provider, {"sub": "alice-sub"})
        assert provider.discoveries == before == 1

    def test_claim_groups_last_for_the_session(self, browser, provider, middleware):
        _sign_in(browser, provider, {"sub": "alice-sub", "groups": ["ops", "traders", 3, ""]})
        assert _whoami(browser).json()["groups"] == ["ops", "traders"]
        assert middleware.store.get("alice").groups == ["ops"]
        _sign_in(browser, provider, {"sub": "alice-sub", "groups": "desk"})
        assert _whoami(browser).json()["groups"] == ["ops", "desk"]

    def test_refused_callbacks(self, browser, gateway, provider):
        # No sign-in started in this browser
        code, state = provider.issue(_start(TestClient(gateway.web_app.get_fastapi())), {"sub": "alice-sub"})
        assert _refused(browser.get(f"/login/oidc/callback?code={code}&state={state}", follow_redirects=False))
        # State from another sign-in
        code, _ = provider.issue(_start(browser), {"sub": "alice-sub"})
        assert _refused(browser.get(f"/login/oidc/callback?code={code}&state=forged", follow_redirects=False))
        # The provider reports an error
        _, state = provider.issue(_start(browser), {"sub": "alice-sub"})
        assert _refused(browser.get(f"/login/oidc/callback?error=access_denied&state={state}", follow_redirects=False))
        # A state that is not ASCII
        assert _refused(browser.get("/login/oidc/callback?code=x&state=%C3%A9", follow_redirects=False))
        assert _whoami(browser).status_code == 403

    def test_failed_code_exchange(self, browser, provider):
        provider.fail_token = True
        try:
            assert _refused(_sign_in(browser, provider, {"sub": "alice-sub"}))
        finally:
            provider.fail_token = False
        assert _whoami(browser).status_code == 403

    def test_unlinked_user_refused(self, browser, provider, caplog):
        with caplog.at_level(logging.INFO):
            assert _refused(_sign_in(browser, provider, {"sub": "carol-sub", "preferred_username": "carol"}))
        assert "carol-sub" in caplog.text
        assert _whoami(browser).status_code == 403

    def test_missing_subject_refused(self, browser, provider):
        assert _refused(_sign_in(browser, provider, {"name": "Nobody"}))

    @pytest.mark.usefixtures("create_principals")
    def test_first_sign_in_creates_principal(self, gateway, provider, middleware):
        browser = TestClient(gateway.web_app.get_fastapi())
        middleware.oidc.id_claim = "preferred_username"
        try:
            assert _sign_in(browser, provider, {"sub": "dave-sub", "preferred_username": "dave", "name": "Dave"}).status_code == 307
            assert _whoami(browser).json() == {"id": "dave", "kind": "person", "name": "Dave", "groups": []}
            assert middleware.store.find_subject(ISSUER, "dave-sub").id == "dave"
            # Signing in again uses the same principal
            other = TestClient(gateway.web_app.get_fastapi())
            assert _sign_in(other, provider, {"sub": "dave-sub", "preferred_username": "renamed"}).status_code == 307
            assert _whoami(other).json()["id"] == "dave"
            # An id that already belongs to another principal is refused
            assert _refused(_sign_in(TestClient(gateway.web_app.get_fastapi()), provider, {"sub": "x-sub", "preferred_username": "bob"}))
            assert middleware.store.get("bob").oidc_subjects == []
            # So is a user without the claim
            assert _refused(_sign_in(TestClient(gateway.web_app.get_fastapi()), provider, {"sub": "y-sub"}))
        finally:
            middleware.oidc.id_claim = "sub"
            middleware.store.remove_principal("dave")

    def test_session_ends_with_principal(self, browser, provider, middleware):
        middleware.store.add_principal(Principal(id="erin", oidc_subjects=[OidcSubject(issuer=ISSUER, subject="erin-sub")]))
        _sign_in(browser, provider, {"sub": "erin-sub"})
        assert _whoami(browser).json()["id"] == "erin"
        middleware.store.remove_principal("erin")
        assert _whoami(browser).status_code == 403
        # A new principal with the same id does not take over sessions of the old one
        middleware.store.add_principal(Principal(id="erin", oidc_subjects=[OidcSubject(issuer=ISSUER, subject="other-erin-sub")]))
        try:
            assert _whoami(browser).status_code == 403
        finally:
            middleware.store.remove_principal("erin")

    def test_logout(self, browser, provider, middleware):
        _sign_in(browser, provider, {"sub": "alice-sub"})
        session = browser.cookies["token"]
        browser.get("/api/v1/auth/logout", follow_redirects=False)
        assert session not in middleware._sessions

    def test_api_keys_still_work(self, browser, middleware):
        _, token = middleware.store.create_key("bob")
        assert browser.get("/api/v1/auth/whoami", headers={"token": token}).json()["id"] == "bob"

    def test_login_page_links_to_sso(self, browser):
        page = browser.get("/login").text
        assert 'href="/login/oidc"' in page
        assert "Sign in with SSO" in page


def test_provider_outage_answers_503(free_port):
    def down(request):
        return httpx2.Response(500)

    oidc = OidcLogin(issuer=ISSUER, client_id="gateway")
    object.__setattr__(oidc, "_client", lambda: httpx2.AsyncClient(transport=httpx2.MockTransport(down)))
    gateway = Gateway(
        modules=[MountRestRoutes(force_mount_all=True), MountPrincipalMiddleware(oidc=oidc)],
        channels=GatewayChannels(),
        settings=GatewaySettings(PORT=free_port),
    )
    gateway.start(rest=True, _in_test=True)
    try:
        browser = TestClient(gateway.web_app.get_fastapi())
        assert browser.get("/login/oidc", follow_redirects=False).status_code == 503
        assert oidc._discovered is None
    finally:
        gateway.stop()


@pytest.mark.asyncio
async def test_discovered_issuer_must_match():
    provider = FakeProvider()
    oidc = OidcLogin(issuer=f"{ISSUER}/", client_id="gateway")
    object.__setattr__(oidc, "_client", lambda: httpx2.AsyncClient(transport=httpx2.MockTransport(provider.handle)))
    with pytest.raises(ValueError, match="issuer"):
        await oidc.authorization_url(state="s", verifier="v", redirect_uri="https://gw.example.com/cb")


@pytest.mark.asyncio
async def test_redirect_uri_override():
    oidc = OidcLogin(issuer=ISSUER, client_id="gateway", authorize_url=f"{ISSUER}/authorize?tenant=x", redirect_uri="https://gw.example.com/cb")
    url = await oidc.authorization_url(state="s", verifier="v", redirect_uri=oidc.redirect_uri)
    query = parse_qs(urlparse(url).query)
    assert query["tenant"] == ["x"]
    assert query["redirect_uri"] == ["https://gw.example.com/cb"]


def test_spaday_login_page_links():
    web = GatewayWebApp(SimpleNamespace(modules=[]), None, GatewaySettings(UI=True, UI_PROVIDER="spaday"), ui=True)
    page, _ = MountPrincipalMiddleware(oidc=OidcLogin(issuer=ISSUER, client_id="gateway"))._auth_pages(web)
    assert "Sign in with SSO" in page
    assert "/login/oidc" in page


def test_oidc_login_returns_to_next(browser, provider):
    start = browser.get("/login/oidc", params={"next": "/?view=orders"}, follow_redirects=False)
    code, state = provider.issue(start.headers["location"], {"sub": "alice-sub"})
    response = browser.get(f"/login/oidc/callback?code={code}&state={state}", follow_redirects=False)
    assert response.headers["location"] == "/?view=orders"


def test_oidc_login_ignores_unsafe_next(browser, provider):
    start = browser.get("/login/oidc", params={"next": "//evil.example"}, follow_redirects=False)
    code, state = provider.issue(start.headers["location"], {"sub": "alice-sub"})
    response = browser.get(f"/login/oidc/callback?code={code}&state={state}", follow_redirects=False)
    assert response.headers["location"] == "/"


def test_login_redirect_oidc_skips_form(free_port):
    oidc = OidcLogin(issuer=ISSUER, client_id="gateway")
    gateway = Gateway(
        modules=[MountRestRoutes(force_mount_all=True), MountPrincipalMiddleware(oidc=oidc, login_redirect="oidc")],
        channels=GatewayChannels(),
        settings=GatewaySettings(PORT=free_port, UI_PROVIDER="spaday"),
    )
    gateway.start(rest=True, ui=True, _in_test=True)
    try:
        browser = TestClient(gateway.web_app.get_fastapi())
        response = browser.get("/", follow_redirects=False)
        assert response.status_code == 307
        assert response.headers["location"] == "/login/oidc?next=%2F"
        assert browser.get("/login").status_code == 200
    finally:
        gateway.stop()


def test_login_redirect_oidc_requires_oidc():
    with pytest.raises(ValueError, match="requires oidc"):
        MountPrincipalMiddleware(login_redirect="oidc")
