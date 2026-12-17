"""Markers that put a csp node between a channel and what a module makes of it.

One goes in the channel's ``Annotated`` metadata, beside any ``State``, ``Stage`` or ``PerspectiveTransforms``::

    quotes: Annotated[ts[Quote], EngineTransforms.conflate("symbol", timedelta(seconds=1))] = None

A module that applies them, as `MountPerspectiveTables` does, is given the node's output in place of the
channel's ticks. The channel itself, and every other module, still has the ticks as they are.
"""

from collections.abc import Callable
from datetime import timedelta
from operator import attrgetter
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


class _Sample(EngineTransform):
    def __init__(self, interval: timedelta):
        self._interval = interval

    def apply(self, edge: Edge) -> Edge:
        return csp.sample(csp.timer(self._interval), edge)


@csp.node
def _latest_by_key(x: ts["T"], interval: timedelta, key: object) -> ts[["T"]]:
    with csp.alarms():
        alarm = csp.alarm(bool)
    with csp.state():
        s_latest = {}

    with csp.start():
        csp.schedule_alarm(alarm, interval, True)

    if csp.ticked(x):
        s_latest[key(x)] = x

    if csp.ticked(alarm):
        csp.schedule_alarm(alarm, interval, True)
        if s_latest:
            latest = list(s_latest.values())
            s_latest.clear()
            return latest


class _Conflate(EngineTransform):
    def __init__(self, keyby: str | tuple[str, ...], interval: timedelta):
        self._key = attrgetter(*((keyby,) if isinstance(keyby, str) else keyby))
        self._interval = interval

    def apply(self, edge: Edge) -> Edge:
        return csp.unroll(_latest_by_key(edge, self._interval, self._key))


class EngineTransforms:
    """The engine transforms a channel can declare. Several on one channel apply in the order declared."""

    @staticmethod
    def node(node: Callable[[Any], Any]) -> EngineTransform:
        """A csp node or graph that takes the channel's time series and returns another, of any type."""
        return _Node(node)

    @staticmethod
    def sample(interval: timedelta) -> EngineTransform:
        """The channel's last tick, once every `interval`."""
        return _Sample(interval)

    @staticmethod
    def conflate(keyby: str | tuple[str, ...], interval: timedelta) -> EngineTransform:
        """Every `interval`, the last tick since the one before for each value of the `keyby` attributes."""
        return _Conflate(keyby, interval)
