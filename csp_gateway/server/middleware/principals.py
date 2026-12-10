"""People and service accounts, and the API keys they authenticate with.

A `PrincipalStore` holds principals and their keys. Entries given in configuration are fixed;
entries created at runtime can be kept in a JSON file. Keys are stored as SHA-256 hashes, and a
key's secret is only ever returned once, when the key is created or rotated.
"""

import hashlib
import json
import logging
import os
import secrets
import tempfile
from contextlib import contextmanager
from copy import deepcopy
from datetime import UTC, datetime
from threading import Lock
from typing import Any, Literal

from pydantic import BaseModel, Field, JsonValue, PrivateAttr, SecretStr, model_validator

__all__ = ("ApiKey", "OidcSubject", "Principal", "PrincipalStore")

log = logging.getLogger(__name__)


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _now() -> datetime:
    return datetime.now(UTC)


class OidcSubject(BaseModel, frozen=True):
    """A user at an OIDC provider: the `sub` claim, which is unique only within the issuer that assigned it."""

    issuer: str = Field(description="The provider's issuer URL, exactly as configured for sign-in.")
    subject: str = Field(description="The `sub` claim.")


class Principal(BaseModel):
    """A person or service account."""

    id: str = Field(description="Unique, stable identifier.")
    kind: Literal["person", "service"] = Field(default="person", description="Whether this is a person or a service account.")
    name: str = Field(default="", description="Display name.")
    groups: list[str] = Field(default_factory=list, description="Groups this principal belongs to.")
    attributes: dict[str, JsonValue] = Field(default_factory=dict, description="Extra identity fields, such as `user` for `AuthFilterMiddleware`.")
    oidc_subjects: list[OidcSubject] = Field(default_factory=list, description="OIDC users that sign in as this principal.")

    def identity(self) -> dict[str, Any]:
        """The identity dict used by `AuthFilterMiddleware` and `Stage(owner=...)`; principal fields override attributes."""
        return {**self.attributes, "id": self.id, "kind": self.kind, "name": self.name, "groups": list(self.groups)}


class ApiKey(BaseModel):
    """An API key belonging to a principal, stored as a hash of its secret."""

    key_id: str = Field(default_factory=lambda: secrets.token_hex(6), description="Public identifier, safe to show and log.")
    principal_id: str = Field(description="The principal this key authenticates as.")
    hash: str = Field(default="", repr=False, description="SHA-256 hex digest of the key's secret.")
    name: str = Field(default="", description="Label for the key.")
    created: datetime = Field(default_factory=_now)
    expires: datetime | None = Field(default=None, description="When the key stops working; never if unset. A naive time is read as UTC.")
    last_used: datetime | None = Field(default=None, description="When the key last authenticated a request, while this process runs.")
    revoked: bool = False
    token: SecretStr | None = Field(default=None, exclude=True, description="The key's secret, accepted in configuration and hashed immediately.")

    @model_validator(mode="after")
    def _hash_token(self) -> "ApiKey":
        if self.token is not None:
            self.hash = _hash(self.token.get_secret_value())
            self.token = None
        if not self.hash:
            raise ValueError("An API key needs a token or a hash")
        return self

    def usable(self) -> bool:
        if self.revoked:
            return False
        if self.expires is None:
            return True
        expires = self.expires if self.expires.tzinfo else self.expires.replace(tzinfo=UTC)
        return _now() < expires


class PrincipalStore(BaseModel):
    """Principals and API keys.

    `principals` and `api_keys` come from configuration and cannot be changed at runtime. Principals and
    keys added at runtime are kept in memory, and in the JSON file at `path` when it is set.
    """

    principals: list[Principal] = Field(default_factory=list, description="Principals defined in configuration.")
    api_keys: list[ApiKey] = Field(default_factory=list, description="API keys defined in configuration.")
    path: str | None = Field(default=None, description="JSON file for principals and keys added at runtime.")

    _lock: Lock = PrivateAttr(default_factory=Lock)
    _principals: dict[str, Principal] = PrivateAttr(default_factory=dict)
    _keys: dict[str, ApiKey] = PrivateAttr(default_factory=dict)
    _by_hash: dict[str, str] = PrivateAttr(default_factory=dict)
    _fixed_principals: set[str] = PrivateAttr(default_factory=set)
    _fixed_keys: set[str] = PrivateAttr(default_factory=set)

    def model_post_init(self, context: Any, /) -> None:
        for principal in self.principals:
            if principal.id in self._principals:
                raise ValueError(f"Principal {principal.id!r} is defined more than once")
            self._check_subjects(principal)
            self._principals[principal.id] = principal
        self._fixed_principals = set(self._principals)
        for key in self.api_keys:
            if key.principal_id not in self._principals:
                raise ValueError(f"API key {key.key_id!r} names unknown principal {key.principal_id!r}")
            if key.key_id in self._keys or key.hash in self._by_hash:
                raise ValueError(f"API key {key.key_id!r} is defined more than once")
            self._add_key(key)
        self._fixed_keys = set(self._keys)
        self._load()

    def get(self, principal_id: str) -> Principal | None:
        with self._lock:
            principal = self._principals.get(principal_id)
            return principal.model_copy(deep=True) if principal else None

    def list_principals(self) -> list[Principal]:
        with self._lock:
            return [principal.model_copy(deep=True) for principal in self._principals.values()]

    def keys_for(self, principal_id: str) -> list[ApiKey]:
        """Every key of a principal, including revoked and expired ones."""
        with self._lock:
            return [key.model_copy() for key in self._keys_for(principal_id)]

    def authenticate(self, token: str) -> tuple[Principal, ApiKey] | None:
        """The principal and key a token belongs to, or None if the key is unknown, revoked, or expired."""
        if not token:
            return None
        with self._lock:
            key = self._keys.get(self._by_hash.get(_hash(token), ""))
            principal = self._valid(key)
            if principal is None:
                return None
            key.last_used = _now()
            return principal.model_copy(deep=True), key.model_copy()

    def check_key(self, key_id: str) -> Principal | None:
        """The principal for a known key id, or None if the key is no longer usable."""
        with self._lock:
            principal = self._valid(self._keys.get(key_id))
            return principal.model_copy(deep=True) if principal else None

    def find_subject(self, issuer: str, subject: str) -> Principal | None:
        """The principal an OIDC user signs in as, or None if the user is not linked to one."""
        with self._lock:
            principal = self._linked(OidcSubject(issuer=issuer, subject=subject))
            return principal.model_copy(deep=True) if principal else None

    def add_principal(self, principal: Principal) -> Principal:
        with self._lock:
            if principal.id in self._principals:
                raise ValueError(f"Principal {principal.id!r} already exists")
            self._check_subjects(principal)
            with self._commit():
                self._principals[principal.id] = principal.model_copy(deep=True)
            return principal

    def remove_principal(self, principal_id: str) -> None:
        """Remove a runtime principal and its keys. They stay removed in memory even if the change cannot be written to `path`."""
        with self._lock:
            if principal_id not in self._principals:
                raise KeyError(principal_id)
            if principal_id in self._fixed_principals:
                raise ValueError(f"Principal {principal_id!r} is defined in configuration")
            del self._principals[principal_id]
            for key in self._keys_for(principal_id):
                del self._keys[key.key_id]
                del self._by_hash[key.hash]
            self._save()

    def set_groups(self, principal_id: str, groups: list[str]) -> Principal:
        """Replace a runtime principal's groups."""
        with self._lock:
            if principal_id not in self._principals:
                raise KeyError(principal_id)
            if principal_id in self._fixed_principals:
                raise ValueError(f"Principal {principal_id!r} is defined in configuration")
            with self._commit():
                self._principals[principal_id].groups = list(groups)
            return self._principals[principal_id].model_copy(deep=True)

    def create_key(self, principal_id: str, name: str = "", expires: datetime | None = None) -> tuple[ApiKey, str]:
        """Create a key for a principal. Returns the key and its secret, which is not stored and cannot be retrieved again."""
        with self._lock:
            if principal_id not in self._principals:
                raise KeyError(principal_id)
            with self._commit():
                key, token = self._new_key(principal_id, name, expires)
            return key.model_copy(), token

    def rotate_key(self, key_id: str) -> tuple[ApiKey, str]:
        """Revoke a usable key and create a replacement with the same principal, name, and expiry."""
        with self._lock:
            old = self._runtime_key(key_id)
            if not old.usable():
                raise ValueError(f"API key {key_id!r} is revoked or expired")
            with self._commit():
                old.revoked = True
                key, token = self._new_key(old.principal_id, old.name, old.expires)
            return key.model_copy(), token

    def revoke_key(self, key_id: str) -> None:
        """Revoke a key. It stays revoked in memory even if the change cannot be written to `path`."""
        with self._lock:
            self._runtime_key(key_id).revoked = True
            self._save()

    def _linked(self, subject: OidcSubject) -> Principal | None:
        return next((principal for principal in self._principals.values() if subject in principal.oidc_subjects), None)

    def _check_subjects(self, principal: Principal) -> None:
        for subject in principal.oidc_subjects:
            if (linked := self._linked(subject)) is not None:
                raise ValueError(f"OIDC subject {subject.subject!r} of {subject.issuer!r} already signs in as {linked.id!r}")

    def _keys_for(self, principal_id: str) -> list[ApiKey]:
        return [key for key in self._keys.values() if key.principal_id == principal_id]

    @contextmanager
    def _commit(self):
        """Apply a change in memory and persist it, restoring the previous state if either step fails."""
        saved = deepcopy((self._principals, self._keys, self._by_hash))
        try:
            yield
            self._save()
        except BaseException:
            self._principals, self._keys, self._by_hash = saved
            raise

    def _valid(self, key: ApiKey | None) -> Principal | None:
        if key is None or not key.usable():
            return None
        return self._principals.get(key.principal_id)

    def _runtime_key(self, key_id: str) -> ApiKey:
        if key_id not in self._keys:
            raise KeyError(key_id)
        if key_id in self._fixed_keys:
            raise ValueError(f"API key {key_id!r} is defined in configuration")
        return self._keys[key_id]

    def _new_key(self, principal_id: str, name: str, expires: datetime | None) -> tuple[ApiKey, str]:
        token = "cgw_" + secrets.token_urlsafe(32)
        key = ApiKey(principal_id=principal_id, name=name, expires=expires, hash=_hash(token))
        while key.key_id in self._keys:
            key.key_id = secrets.token_hex(6)
        self._add_key(key)
        return key, token

    def _add_key(self, key: ApiKey) -> None:
        self._keys[key.key_id] = key
        self._by_hash[key.hash] = key.key_id

    def _load(self) -> None:
        if not self.path:
            return
        if not os.path.isdir(os.path.dirname(os.path.abspath(self.path))):
            raise ValueError(f"The directory for {self.path} does not exist")
        if not os.path.exists(self.path):
            return
        with open(self.path) as handle:
            data = json.load(handle)
        if not isinstance(data, dict):
            raise TypeError(f"{self.path} does not hold a principal store")
        shadowed = set()
        for raw in data.get("principals", []):
            principal = Principal.model_validate(raw)
            if principal.id in self._principals:
                log.warning("Ignoring principal %r in %s: the id is already defined", principal.id, self.path)
                shadowed.add(principal.id)
                continue
            try:
                self._check_subjects(principal)
            except ValueError as exc:
                log.warning("Ignoring principal %r in %s: %s", principal.id, self.path, exc)
                shadowed.add(principal.id)
                continue
            self._principals[principal.id] = principal
        for raw in data.get("api_keys", []):
            key = ApiKey.model_validate(raw)
            if key.principal_id in shadowed or key.principal_id not in self._principals or key.key_id in self._keys or key.hash in self._by_hash:
                log.warning(
                    "Ignoring API key %r in %s: its principal was ignored or is unknown, or its id or secret is in use", key.key_id, self.path
                )
                continue
            self._add_key(key)

    def _save(self) -> None:
        if not self.path:
            return
        data = {
            "principals": [p.model_dump(mode="json") for pid, p in self._principals.items() if pid not in self._fixed_principals],
            "api_keys": [k.model_dump(mode="json") for kid, k in self._keys.items() if kid not in self._fixed_keys],
        }
        directory = os.path.dirname(os.path.abspath(self.path))
        fd, tmp = tempfile.mkstemp(dir=directory, prefix=".principals-")
        try:
            with os.fdopen(fd, "w") as handle:
                json.dump(data, handle, indent=1)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp, self.path)
        except BaseException:
            os.unlink(tmp)
            raise
