"""Markers that put a csp node between a channel and what a module makes of it.

One goes in the channel's ``Annotated`` metadata, beside any ``State``, ``Stage`` or ``PerspectiveTransforms``::

    quotes: Annotated[ts[Quote], EngineTransforms.conflate("symbol", timedelta(seconds=1))] = None

A module that applies them, as `MountPerspectiveTables` does, is given the node's output in place of the
channel's ticks. The channel itself, and every other module, still has the ticks as they are.
"""

from collections.abc import Callable
from datetime import timedelta
from typing import Any, TypeVar

import csp
from csp import ts
from csp.impl.wiring.edge import Edge

__all__ = (
    "EngineTransform",
    "EngineTransforms",
)


T = TypeVar("T")


class EngineTransform:
    """A csp node applied to a channel's ticks, on the engine thread, for the modules that take it."""

    def apply(self, edge: Edge) -> Edge:
        """The time series a module is given in place of `edge`."""
        raise NotImplementedError


class _Node(EngineTransform):
    def __init__(self, node: Callable[[Edge], Edge]):
        self._node = node

    def apply(self, edge: Edge) -> Edge:
        out = self._node(edge)
        if not isinstance(out, Edge):
            raise TypeError(
                f"Engine transform {getattr(self._node, '__name__', self._node)!r} returned {type(out).__name__}, and has to return one time series"
            )
        return out


def _positive(interval: timedelta) -> timedelta:
    if interval <= timedelta(0):
        raise ValueError(f"The interval of an engine transform has to be positive, and is {interval}")
    return interval


@csp.node
def _last_in_interval(x: ts["T"], interval: timedelta) -> ts["T"]:
    with csp.alarms():
        alarm = csp.alarm(bool)
    with csp.state():
        s_ticked = False

    with csp.start():
        csp.schedule_alarm(alarm, interval, True)

    if csp.ticked(x):
        s_ticked = True

    if csp.ticked(alarm):
        csp.schedule_alarm(alarm, interval, True)
        if s_ticked:
            s_ticked = False
            return x


class _Sample(EngineTransform):
    def __init__(self, interval: timedelta):
        self._interval = _positive(interval)

    def apply(self, edge: Edge) -> Edge:
        return _last_in_interval(edge, self._interval)


def _key(record: Any, names: tuple[str, ...]) -> Any:
    """What a record is conflated by: its `names` attributes, or items of a dict, with None for one it does not have."""
    key = tuple(record.get(name) if isinstance(record, dict) else getattr(record, name, None) for name in names)
    try:
        hash(key)
    except TypeError:
        # A list, say, which cannot key a dict but says what it holds.
        return repr(key)
    return key


@csp.node
def _latest_by_key(x: ts["T"], interval: timedelta, names: tuple) -> ts[["T"]]:
    with csp.alarms():
        alarm = csp.alarm(bool)
    with csp.state():
        s_latest = {}

    with csp.start():
        csp.schedule_alarm(alarm, interval, True)

    if csp.ticked(x):
        key = _key(x, names)
        # Taken out first, so that the records of an interval come out in the order they last ticked.
        s_latest.pop(key, None)
        s_latest[key] = x

    if csp.ticked(alarm):
        csp.schedule_alarm(alarm, interval, True)
        if s_latest:
            latest = list(s_latest.values())
            s_latest.clear()
            return latest


class _Conflate(EngineTransform):
    def __init__(self, keyby: str | tuple[str, ...], interval: timedelta):
        self._names = (keyby,) if isinstance(keyby, str) else tuple(keyby)
        self._interval = _positive(interval)

    def apply(self, edge: Edge) -> Edge:
        return csp.unroll(_latest_by_key(edge, self._interval, self._names))


class EngineTransforms:
    """The engine transforms a channel can declare. Several on one channel apply in the order declared."""

    @staticmethod
    def node(node: Callable[[Any], Any]) -> EngineTransform:
        """A csp node or graph that takes the channel's time series and returns another, of any type."""
        return _Node(node)

    @staticmethod
    def sample(interval: timedelta) -> EngineTransform:
        """The last record to tick in each `interval`, at its end. Nothing for an interval with no tick.

        Of a list or a dict basket, whose records are taken one at a time, that is one record: `conflate`
        keeps one for each key.
        """
        return _Sample(interval)

    @staticmethod
    def conflate(keyby: str | tuple[str, ...], interval: timedelta) -> EngineTransform:
        """At the end of each `interval`, the last record to tick in it for each value of the `keyby` attributes.

        They come out in the order they last ticked. A record without an attribute, or a dict without the
        item, is keyed by None for it.
        """
        return _Conflate(keyby, interval)
