"""Sign-in with an OIDC provider's authorization code flow, for `MountPrincipalMiddleware`."""

import base64
import hashlib
from typing import Any
from urllib.parse import urlencode

import httpx2
from pydantic import BaseModel, Field, PrivateAttr, SecretStr

__all__ = ("OidcLogin",)


class OidcLogin(BaseModel):
    """An OIDC provider that people sign in with.

    Endpoints are read from the issuer's discovery document unless they are set here. The signed-in
    user's claims come from the userinfo endpoint.
    """

    issuer: str = Field(description="The provider's issuer URL. OIDC subjects linked to principals must use the same string.")
    client_id: str = Field(description="This gateway's client id at the provider.")
    client_secret: SecretStr | None = Field(default=None, description="The client secret, for confidential clients.")
    scopes: list[str] = Field(default_factory=lambda: ["openid", "profile", "email"], description="Scopes to request.")
    authorize_url: str | None = Field(default=None, description="Authorization endpoint; discovered if unset.")
    token_url: str | None = Field(default=None, description="Token endpoint; discovered if unset.")
    userinfo_url: str | None = Field(default=None, description="Userinfo endpoint; discovered if unset.")
    redirect_uri: str | None = Field(
        default=None,
        description="Callback URL registered with the provider. Defaults to `/login/oidc/callback` on the URL the request came in on.",
    )
    verify_ssl: bool = Field(default=True, description="Verify the provider's TLS certificates.")
    create_principals: bool = Field(
        default=False,
        description="Create a principal the first time an unlinked user signs in. When off, unlinked users are refused.",
    )
    id_claim: str = Field(default="sub", description="Claim used as the id of a created principal, such as `preferred_username` or `email`.")
    groups_claim: str | None = Field(default=None, description="Claim whose groups are added to the principal's groups for the session.")

    _discovered: dict[str, Any] | None = PrivateAttr(default=None)

    def _client(self) -> httpx2.AsyncClient:
        return httpx2.AsyncClient(verify=self.verify_ssl)

    async def _endpoint(self, name: str) -> str:
        override = {"authorization_endpoint": self.authorize_url, "token_endpoint": self.token_url, "userinfo_endpoint": self.userinfo_url}[name]
        if override:
            return override
        if self._discovered is None:
            async with self._client() as client:
                response = await client.get(f"{self.issuer.rstrip('/')}/.well-known/openid-configuration")
                response.raise_for_status()
                discovered = response.json()
            # Required by OIDC discovery, and catches an issuer configured with a different spelling
            if discovered.get("issuer") != self.issuer:
                raise ValueError(f"The discovery document is for issuer {discovered.get('issuer')!r}, not {self.issuer!r}")
            self._discovered = discovered
        return self._discovered[name]

    async def authorization_url(self, *, state: str, verifier: str, redirect_uri: str) -> str:
        """Where to send the browser to sign in, with a PKCE S256 challenge for `verifier`."""
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
        query = urlencode(
            {
                "response_type": "code",
                "client_id": self.client_id,
                "redirect_uri": redirect_uri,
                "scope": " ".join(self.scopes),
                "state": state,
                "code_challenge": challenge,
                "code_challenge_method": "S256",
            }
        )
        url = await self._endpoint("authorization_endpoint")
        return f"{url}{'&' if '?' in url else '?'}{query}"

    async def claims(self, *, code: str, verifier: str, redirect_uri: str) -> dict[str, Any]:
        """Exchange an authorization code for an access token, and return the user's claims from userinfo."""
        data = {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": redirect_uri,
            "client_id": self.client_id,
            "code_verifier": verifier,
        }
        if self.client_secret is not None:
            data["client_secret"] = self.client_secret.get_secret_value()
        token_url = await self._endpoint("token_endpoint")
        userinfo_url = await self._endpoint("userinfo_endpoint")
        async with self._client() as client:
            response = await client.post(token_url, data=data)
            response.raise_for_status()
            access_token = response.json()["access_token"]
            response = await client.get(userinfo_url, headers={"Authorization": f"Bearer {access_token}"})
            response.raise_for_status()
            claims = response.json()
        if not isinstance(claims, dict) or not isinstance(claims.get("sub"), str) or not claims["sub"]:
            raise ValueError("The userinfo response has no subject")
        return claims
