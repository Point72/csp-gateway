"""Authenticate requests as principals from a `PrincipalStore`."""

import logging
from base64 import urlsafe_b64decode, urlsafe_b64encode
from binascii import Error as Base64Error
from datetime import datetime, timedelta
from secrets import compare_digest, token_urlsafe
from socket import gethostname
from typing import Any, Literal, NamedTuple
from urllib.parse import urlencode

from fastapi import APIRouter, HTTPException, Request, Security
from fastapi.exceptions import WebSocketException
from fastapi.responses import RedirectResponse
from pydantic import Field, PrivateAttr, model_validator
from starlette.requests import HTTPConnection
from starlette.status import HTTP_403_FORBIDDEN, HTTP_503_SERVICE_UNAVAILABLE, WS_1008_POLICY_VIOLATION
from starlette.websockets import WebSocket

from ..settings import GatewaySettings
from ..web import GatewayWebApp
from ..web.authorization import Authorizer
from .api_key import MountAPIKeyMiddleware, safe_next
from .base import IdentityAwareMiddlewareMixin
from .hacks.api_key_middleware_websocket_fix import (
    APIKeyCookie,
    APIKeyHeader,
    APIKeyQuery,
)
from .oidc_login import OidcLogin
from .principals import OidcSubject, Principal, PrincipalStore, _now

__all__ = ("MountPrincipalMiddleware",)

log = logging.getLogger(__name__)

# How long a browser has to finish signing in at the OIDC provider
_OIDC_LOGIN_TIMEOUT = timedelta(minutes=10)


class _Session(NamedTuple):
    expiry: datetime
    # Set for a session started with an API key, which ends when the key stops working
    key_id: str | None = None
    # Set for a session started through OIDC, which ends when the subject is no longer linked to a principal
    subject: OidcSubject | None = None
    # Groups from the OIDC provider's groups claim, for this session only
    groups: tuple[str, ...] = ()


class MountPrincipalMiddleware(MountAPIKeyMiddleware, IdentityAwareMiddlewareMixin):
    """Authenticate each request as a principal from `store`.

    A request authenticates with one of the store's API keys, in the query string or a header named
    `api_key_name`, or with the session cookie that `/auth/login` sets. When `oidc` is set, people can
    also sign in with an OIDC provider at `/login/oidc`, which sets the same session cookie. The
    principal is available to routes as `request.state.principal`, and its identity dict as
    `request.state.identity`.
    """

    store: PrincipalStore = Field(default_factory=PrincipalStore, description="The principals and API keys to authenticate against.")
    api_key: str | list[str] | None = Field(default=None, exclude=True, description="Not used: keys come from `store`.")
    oidc: OidcLogin | None = Field(default=None, description="OIDC provider for single sign-on.")
    authorizer: Authorizer = Field(default_factory=Authorizer, description="Decides what each principal may do; the default allows everything.")
    login_redirect: Literal["page", "oidc"] = Field(
        default="page",
        description="Where a browser without a session is sent: the login page, or straight to the OIDC provider (needs `oidc`).",
    )

    _sessions: dict[str, _Session] = PrivateAttr(default_factory=dict)

    @model_validator(mode="after")
    def _check_login_redirect(self) -> "MountPrincipalMiddleware":
        if self.login_redirect == "oidc" and self.oidc is None:
            raise ValueError("login_redirect='oidc' requires oidc to be set")
        return self

    @property
    def cookie_name(self) -> str:
        return self.api_key_name

    def info(self, settings: GatewaySettings) -> str:
        return f"\tLogin: http://{gethostname()}:{settings.PORT}/login"

    @property
    def _oidc_cookie_name(self) -> str:
        return f"{self.api_key_name}_oidc"

    def _from_session(self, session_id: str | None) -> Principal | None:
        session = self._sessions.get(session_id) if session_id else None
        if session is None:
            return None
        if _now() >= session.expiry:
            self._sessions.pop(session_id, None)
            return None
        if session.key_id is not None:
            return self.store.check_key(session.key_id)
        principal = self.store.find_subject(session.subject.issuer, session.subject.subject)
        if principal is not None:
            principal.groups += [group for group in session.groups if group not in principal.groups]
        return principal

    def _from_token(self, token: str | None) -> Principal | None:
        result = self.store.authenticate(token) if token else None
        return result[0] if result else None

    def _resolve(self, cookie: str | None, query: str | None, header: str | None) -> Principal | None:
        return self._from_session(cookie) or self._from_token(query) or self._from_token(header)

    def _create_session(self, **fields: Any) -> str:
        now = _now()
        for session_id, session in list(self._sessions.items()):
            if now >= session.expiry:
                self._sessions.pop(session_id, None)
        session_id = token_urlsafe(32)
        self._sessions[session_id] = _Session(expiry=now + self.api_key_timeout, **fields)
        return session_id

    def _start_session(self, request: Request, response: RedirectResponse, **fields: Any) -> None:
        """Set a new session cookie on `response`, ending the session this browser already had."""
        self._sessions.pop(request.cookies.get(self.api_key_name, ""), None)
        response.set_cookie(
            self.api_key_name,
            value=self._create_session(**fields),
            domain=self.domain,
            httponly=True,
            max_age=int(self.api_key_timeout.total_seconds()),
        )

    def _oidc_principal(self, claims: dict[str, Any]) -> Principal | None:
        """The principal an OIDC user signs in as, creating it if `oidc.create_principals` is set."""
        subject = OidcSubject(issuer=self.oidc.issuer, subject=claims["sub"])
        principal = self.store.find_subject(subject.issuer, subject.subject)
        if principal is not None:
            return principal
        if not self.oidc.create_principals:
            log.info("OIDC sign-in refused: subject %r of %r is not linked to a principal", subject.subject, subject.issuer)
            return None
        principal_id = claims.get(self.oidc.id_claim)
        if not isinstance(principal_id, str) or not principal_id:
            log.warning("OIDC sign-in refused: subject %r has no %r claim", subject.subject, self.oidc.id_claim)
            return None
        name = claims.get("name")
        try:
            return self.store.add_principal(Principal(id=principal_id, name=name if isinstance(name, str) else "", oidc_subjects=[subject]))
        except ValueError as exc:
            # Another sign-in by the same user may have created it first
            principal = self.store.find_subject(subject.issuer, subject.subject)
            if principal is None:
                log.warning("OIDC sign-in refused for subject %r: %s", subject.subject, exc)
            return principal

    def _claim_groups(self, claims: dict[str, Any]) -> tuple[str, ...]:
        groups = claims.get(self.oidc.groups_claim) if self.oidc.groups_claim else None
        if isinstance(groups, str):
            groups = [groups]
        if not isinstance(groups, list):
            return ()
        return tuple(dict.fromkeys(group for group in groups if isinstance(group, str) and group))

    def _login_links(self, app: GatewayWebApp) -> list[tuple[str, str]]:
        return [("Sign in with SSO", "/login/oidc")] if self.oidc is not None else []

    def _provider_login_url(self, request: Request, next: str) -> str | None:
        # A signed-in principal refused a page would come straight back, so only those without a session skip the form
        if self.login_redirect == "oidc" and getattr(request.state, "principal", None) is None:
            return f"/login/oidc?{urlencode({'next': next})}"
        return None

    async def get_identity_from_credentials(
        self,
        *,
        cookies: dict[str, str] | None = None,
        headers: dict[str, str] | None = None,
        query_params: dict[str, str] | None = None,
    ) -> dict[str, Any] | None:
        principal = self._resolve(
            (cookies or {}).get(self.api_key_name),
            (query_params or {}).get(self.api_key_name),
            (headers or {}).get(self.api_key_name),
        )
        return principal.identity() if principal else None

    def validate(self):
        """Return a FastAPI dependency that authenticates the request and records its principal."""
        api_key_query_security = Security(APIKeyQuery(name=self.api_key_name, auto_error=False))
        api_key_header_security = Security(APIKeyHeader(name=self.api_key_name, auto_error=False))
        api_key_cookie_security = Security(APIKeyCookie(name=self.api_key_name, auto_error=False))

        async def validate_credentials(
            conn: HTTPConnection,
            api_key_query: str = api_key_query_security,
            api_key_header: str = api_key_header_security,
            api_key_cookie: str = api_key_cookie_security,
        ) -> str:
            principal = self._resolve(api_key_cookie, api_key_query, api_key_header)
            if principal is None:
                if isinstance(conn, WebSocket):
                    raise WebSocketException(code=WS_1008_POLICY_VIOLATION, reason=self.unauthorized_status_message)
                raise HTTPException(status_code=HTTP_403_FORBIDDEN, detail=self.unauthorized_status_message)
            conn.state.principal = principal
            conn.state.identity = principal.identity()
            return principal.id

        return validate_credentials

    def rest(self, app: GatewayWebApp) -> None:
        # Routes find the authorizer through the app
        app.app.state.principal_middleware = self
        auth_router: APIRouter = app.get_router("auth")

        @auth_router.get("/login")
        async def route_login_and_add_cookie(request: Request, token: str = "", next: str = ""):
            result = self.store.authenticate(token) if token else None
            if result is None:
                raise HTTPException(status_code=HTTP_403_FORBIDDEN, detail=self.unauthorized_status_message)
            response = RedirectResponse(url=app.root_path_url(request, safe_next(next)))
            self._start_session(request, response, key_id=result[1].key_id)
            return response

        @auth_router.get("/logout")
        async def route_logout_and_remove_cookie(request: Request):
            self._sessions.pop(request.cookies.get(self.api_key_name, ""), None)
            response = RedirectResponse(url=app.root_path_url(request, "/login"))
            response.delete_cookie(self.api_key_name, domain=self.domain)
            return response

        @auth_router.get("/whoami")
        async def route_whoami(request: Request) -> dict[str, Any]:
            return request.state.identity

        if self.oidc is not None:
            self._oidc_routes(app)
        self._setup_public_routes(app)

    def _oidc_routes(self, app: GatewayWebApp) -> None:
        # Public: the browser has no session yet when it arrives at either route
        public_router: APIRouter = app.get_router("public")

        def redirect_uri(request: Request) -> str:
            return self.oidc.redirect_uri or str(request.url_for("oidc_callback"))

        @public_router.get("/login/oidc", include_in_schema=False)
        async def oidc_login(request: Request, next: str = ""):
            state, verifier = token_urlsafe(32), token_urlsafe(48)
            try:
                url = await self.oidc.authorization_url(state=state, verifier=verifier, redirect_uri=redirect_uri(request))
            except Exception as exc:
                log.warning("OIDC sign-in unavailable: %s", exc)
                raise HTTPException(status_code=HTTP_503_SERVICE_UNAVAILABLE, detail="sign-in is unavailable") from exc
            response = RedirectResponse(url=url)
            # Host-only, unlike the session cookie: only this host needs it, and other hosts under
            # `domain` should not be able to read it
            response.set_cookie(
                self._oidc_cookie_name,
                # token_urlsafe and unpadded urlsafe base64 never contain "."
                value=f"{state}.{verifier}.{urlsafe_b64encode(safe_next(next).encode()).decode().rstrip('=')}",
                httponly=True,
                samesite="lax",
                max_age=int(_OIDC_LOGIN_TIMEOUT.total_seconds()),
            )
            return response

        @public_router.get("/login/oidc/callback", name="oidc_callback", include_in_schema=False)
        async def oidc_callback(request: Request, code: str = "", state: str = ""):
            expected_state, _, rest = request.cookies.get(self._oidc_cookie_name, "").partition(".")
            verifier, _, encoded_next = rest.partition(".")
            if not code or not state or not verifier or not compare_digest(state.encode(), expected_state.encode()):
                raise HTTPException(status_code=HTTP_403_FORBIDDEN, detail=self.unauthorized_status_message)
            try:
                claims = await self.oidc.claims(code=code, verifier=verifier, redirect_uri=redirect_uri(request))
                principal = self._oidc_principal(claims)
            except Exception as exc:
                log.warning("OIDC sign-in failed: %s", exc)
                raise HTTPException(status_code=HTTP_403_FORBIDDEN, detail=self.unauthorized_status_message) from exc
            if principal is None:
                raise HTTPException(status_code=HTTP_403_FORBIDDEN, detail=self.unauthorized_status_message)
            try:
                next = urlsafe_b64decode(encoded_next + "=" * (-len(encoded_next) % 4)).decode()
            except (Base64Error, UnicodeDecodeError):
                next = "/"
            response = RedirectResponse(url=app.root_path_url(request, safe_next(next)))
            response.delete_cookie(self._oidc_cookie_name)
            subject = OidcSubject(issuer=self.oidc.issuer, subject=claims["sub"])
            self._start_session(request, response, subject=subject, groups=self._claim_groups(claims))
            return response
