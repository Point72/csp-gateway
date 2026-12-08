"""Decide what an authenticated principal may do with each channel.

Routes ask the `Authorizer` of the app's `MountPrincipalMiddleware` before reading, sending, staging,
or releasing. Without that middleware, or with the default `Authorizer`, everything is allowed.
"""

from collections.abc import Iterable
from typing import TYPE_CHECKING, Any, Literal

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict
from starlette.requests import HTTPConnection
from starlette.status import HTTP_403_FORBIDDEN

if TYPE_CHECKING:
    from ..middleware.principals import Principal

__all__ = ("ALLOW", "ALL_CHANNELS", "Authorizer", "Decision", "Verb", "authorize", "authorize_identity", "require")

Verb = Literal["read", "send", "stage", "approve"]

# The channel asked about by requests that can reach any channel, such as Perspective tables
ALL_CHANNELS = "*"


class Decision(BaseModel, frozen=True):
    """Whether an action is allowed, and if not, why."""

    allowed: bool
    reason: str = ""


ALLOW = Decision(allowed=True)


class Authorizer(BaseModel):
    """Decides what each principal may do. This default allows every request.

    Subclasses override `authorize`. The verbs are:

    - `read`: `last`, `next`, `lookup`, `state`, static fields, staged contents (including the
      staging panel), websocket subscriptions, and Perspective tables;
    - `send`: REST and websocket sends, and the controls that act on the graph;
    - `stage`: adding to staging;
    - `approve`: releasing staged items, and removing them.

    `authorize` is called for every checked request, from the server's event loop or worker threads,
    so it must be fast, must not block, and must be thread-safe.
    """

    # A misspelled setting must fail rather than leave this allow-everything default in place
    model_config = ConfigDict(extra="forbid")

    def authorize(self, principal: "Principal | None", verb: Verb, channel: str, item: Any = None) -> Decision:
        """Decide one action.

        `channel` is the channel's field name (for state routes, the channel the state is built
        from), or `ALL_CHANNELS` for requests that can reach any channel. Sends, stage additions, and
        controls are decided once per record, with `item` set to the validated record; other
        requests are decided once, with `item` None.
        """
        return ALLOW


def authorize(conn: HTTPConnection, verb: Verb, channel: str, items: Iterable[Any] = ()) -> Decision:
    """Ask the app's authorizer about each item in turn, stopping at the first refusal.

    An empty `items` is asked about once with `None`, so a request with nothing in it is still checked.
    """
    middleware = getattr(conn.app.state, "principal_middleware", None)
    if middleware is None:
        return ALLOW
    principal = getattr(conn.state, "principal", None)
    for item in list(items) or [None]:
        decision = middleware.authorizer.authorize(principal, verb, channel, item)
        if not decision.allowed:
            return decision
    return ALLOW


def authorize_identity(app: Any, identity: dict[str, Any] | None, verb: Verb, channel: str) -> Decision:
    """Ask the authorizer about the principal behind an identity dict, for code that has no request at hand.

    The principal is read from the store, with the identity's groups, which include any that came
    from a sign-in for that session. An identity whose principal no longer exists is refused.
    """
    middleware = getattr(app.state, "principal_middleware", None)
    if middleware is None:
        return ALLOW
    principal = middleware.store.get(identity["id"]) if identity and "id" in identity else None
    if principal is None:
        return Decision(allowed=False, reason="Unknown principal")
    principal.groups = list(identity.get("groups", principal.groups))
    return middleware.authorizer.authorize(principal, verb, channel, None)


def require(conn: HTTPConnection, verb: Verb, channel: str, items: Iterable[Any] = ()) -> None:
    """Like `authorize`, but raise a 403 with the authorizer's reason on refusal."""
    decision = authorize(conn, verb, channel, items)
    if not decision.allowed:
        raise HTTPException(status_code=HTTP_403_FORBIDDEN, detail=decision.reason or f"Not allowed to {verb} {channel}")
