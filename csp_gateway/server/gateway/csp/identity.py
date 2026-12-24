"""A marker that says which attributes of a channel's records are their id and their timestamp.

It goes in the channel's ``Annotated`` metadata, beside any ``State`` or ``Stage``::

    orders: Annotated[ts[Order], Identity(id="order_id", timestamp="created")] = None

``GatewayStruct`` records have an ``id`` and a ``timestamp`` of their own and need no marker. For any
other record type the marker is what lets its records be looked up by id, staged by it, and given a new
id and timestamp when a snapshot is replayed.

A ``GatewayStruct``'s id is made for each record. A declared id is a key that records share: the latest
record of a channel with an id is the one looked up by it, and the one a staging area holds for it.
"""

from datetime import UTC, datetime
from typing import Any

from csp_gateway.utils.id_generator import get_counter
from csp_gateway.utils.struct.psp_rows import row_fields

__all__ = ("Identity",)


class Identity:
    """Which attributes of a channel's records are their id and, if they have one, their timestamp."""

    def __init__(self, id: str = "id", timestamp: str | None = None) -> None:
        self.id = id
        self.timestamp = timestamp

    def __repr__(self) -> str:
        return f"Identity(id={self.id!r}, timestamp={self.timestamp!r})"

    def id_of(self, record: Any) -> Any:
        """The id of a record, or None for one that has none."""
        return getattr(record, self.id, None)

    def renew(self, record: Any, *, id: bool = False, timestamp: bool = False) -> None:
        """Give a record a new id, from the gateway's id generator, a timestamp of now, or both.

        The new id is a whole number where the record's id is one, and text otherwise, as a
        `GatewayStruct`'s is. Raises `TypeError` for a record that cannot be changed, as a frozen one cannot.
        """
        try:
            if id:
                new = get_counter().next()
                setattr(record, self.id, new if type(getattr(record, self.id, None)) is int else str(new))
            if timestamp and self.timestamp is not None:
                # Naive UTC, as a GatewayStruct's is.
                setattr(record, self.timestamp, datetime.now(UTC).replace(tzinfo=None))
        except Exception as error:
            raise TypeError(f"A {type(record).__name__} cannot be given a new id or timestamp: {error}") from error

    def frozen(self, record_type: Any) -> bool:
        """Whether records of a type cannot be given a new id or timestamp, as they, or those fields of them, cannot be changed once made."""
        params = getattr(record_type, "__dataclass_params__", None)
        if params is not None and params.frozen:
            return True
        if getattr(getattr(record_type, "__struct_config__", None), "frozen", False):
            return True
        if getattr(record_type, "model_config", {}).get("frozen", False):
            return True
        fields = getattr(record_type, "model_fields", {})
        return any(getattr(fields.get(name), "frozen", False) for name in (self.id, self.timestamp))

    def check(self, channel: str, record_type: Any) -> None:
        """Raise for a channel whose records do not have the attributes this says they do."""
        fields = row_fields(record_type)
        if fields is None:
            raise TypeError(f"{channel} declares {self!r}, and {record_type!r} is not a pydantic model, dataclass, csp.Struct or msgspec.Struct")
        for name in (self.id, self.timestamp):
            if name is not None and name not in fields:
                raise TypeError(f"{channel} declares {self!r}, and {record_type.__name__} has no field {name!r}")
