"""A marker that has a channel recorded in JSON snapshots.

It goes in the channel's ``Annotated`` metadata, beside any ``State``, ``Stage`` or ``Identity``::

    orders: Annotated[ts[Order], Snapshot()] = None

Channels of ``GatewayStruct`` records are recorded with no marker. A channel of any other record type,
a plain pydantic model, dataclass, ``csp.Struct`` or ``msgspec.Struct``, is recorded only where it is
marked, so that a gateway's snapshots hold what they held before unless it says otherwise.
"""

__all__ = ("Snapshot",)


class Snapshot:
    """Has a channel whose records are not ``GatewayStruct`` recorded in JSON snapshots, and replayed from them."""

    def __repr__(self) -> str:
        return "Snapshot()"
