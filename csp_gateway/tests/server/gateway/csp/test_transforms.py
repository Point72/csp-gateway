from datetime import datetime, timedelta
from typing import Annotated

import csp
import pytest
from csp import ts

from csp_gateway import (
    ChannelSelection,
    EngineTransforms,
    Gateway,
    GatewayChannels,
    GatewayStruct,
    MountPerspectiveTables,
    PerspectiveTransforms,
    State,
)
from csp_gateway.utils.struct.psp_rows import PspRowsEncoder

_START = datetime(2026, 1, 1)


class _Quote(GatewayStruct):
    symbol: str
    venue: str = "X"
    bid: float = 0.0
    legs: list[float] = []


class _FlatQuote(csp.Struct):
    symbol: str
    bid: float
    n_legs: int


@csp.node
def _flatten(quote: ts[_Quote]) -> ts[_FlatQuote]:
    if csp.ticked(quote):
        return _FlatQuote(symbol=quote.symbol, bid=quote.bid, n_legs=len(quote.legs))


@csp.node
def _as_dict(quote: ts[_Quote]) -> ts[dict]:
    if csp.ticked(quote):
        return {"symbol": quote.symbol, "spread": quote.bid / 2}


@csp.node
def _doubled(quote: ts[_Quote]) -> ts[[_Quote]]:
    if csp.ticked(quote):
        return [quote, quote]


def _ticks(*quotes):
    """Each quote a second after the one before, starting a second in."""
    return csp.curve(_Quote, [(timedelta(seconds=i + 1), quote) for i, quote in enumerate(quotes)])


def _run(transform, *quotes, seconds=10):
    @csp.graph
    def graph():
        csp.add_graph_output("out", transform.apply(_ticks(*quotes)))

    return [(time - _START, value) for time, value in csp.run(graph, starttime=_START, endtime=timedelta(seconds=seconds))["out"]]


class TestEngineTransforms:
    def test_node(self):
        out = _run(EngineTransforms.node(_flatten), _Quote(symbol="A", bid=1.5, legs=[1.0, 2.0]))
        assert out == [(timedelta(seconds=1), _FlatQuote(symbol="A", bid=1.5, n_legs=2))]

    def test_a_node_has_to_return_a_time_series(self):
        with pytest.raises(TypeError, match="Engine transform .* returned NoneType, and has to return one time series"):
            _run(EngineTransforms.node(lambda edge: None), _Quote(symbol="A"))

    def test_sample(self):
        quotes = [_Quote(symbol="A", bid=float(i)) for i in range(1, 6)]
        out = _run(EngineTransforms.sample(timedelta(seconds=2)), *quotes, seconds=6)
        assert [(time, quote.bid) for time, quote in out] == [(timedelta(seconds=2), 2.0), (timedelta(seconds=4), 4.0), (timedelta(seconds=6), 5.0)]

    def test_conflate(self):
        quotes = [_Quote(symbol="A", bid=1.0), _Quote(symbol="B", bid=2.0), _Quote(symbol="A", bid=3.0), _Quote(symbol="A", bid=4.0)]
        out = _run(EngineTransforms.conflate("symbol", timedelta(seconds=3)), *quotes, seconds=9)
        assert [(time, quote.symbol, quote.bid) for time, quote in out] == [
            (timedelta(seconds=3), "A", 3.0),
            (timedelta(seconds=3), "B", 2.0),
            (timedelta(seconds=6), "A", 4.0),
        ]

    def test_conflate_by_several_attributes(self):
        quotes = [_Quote(symbol="A", venue="X", bid=1.0), _Quote(symbol="A", venue="Y", bid=2.0), _Quote(symbol="A", venue="X", bid=3.0)]
        out = _run(EngineTransforms.conflate(("symbol", "venue"), timedelta(seconds=5)), *quotes)
        assert [(quote.venue, quote.bid) for _, quote in out] == [("X", 3.0), ("Y", 2.0)]


class _Channels(GatewayChannels):
    plain: ts[_Quote] = None
    flat: Annotated[ts[_Quote], EngineTransforms.node(_flatten)] = None
    flat_list: Annotated[ts[list[_Quote]], State(keyby="id"), EngineTransforms.node(_flatten)] = None
    flat_basket: Annotated[dict[str, ts[_Quote]], EngineTransforms.node(_flatten)] = None
    spreads: Annotated[ts[_Quote], EngineTransforms.node(_as_dict), PerspectiveTransforms.columns(symbol=str, spread=float)] = None
    doubled: Annotated[ts[_Quote], EngineTransforms.node(_doubled)] = None
    both: Annotated[ts[_Quote], EngineTransforms.conflate("symbol", timedelta(seconds=1)), EngineTransforms.node(_flatten)] = None
    undeclared: Annotated[ts[_Quote], EngineTransforms.node(_as_dict)] = None

    def dynamic_keys(self):
        return {_Channels.flat_basket: ["a", "b"]}


class TestPerspective:
    def _module(self, *channels):
        module = MountPerspectiveTables(channel_selection=ChannelSelection(include=list(channels)), default_limit=10)
        csp.run(Gateway(modules=[module], channels=_Channels()).graph, starttime=_START, endtime=timedelta(seconds=1))
        return module

    def test_a_table_has_the_rows_of_the_transformed_series(self):
        module = self._module("plain", "flat", "flat_list", "flat_basket", "spreads", "doubled", "both")
        flat = {"symbol": "string", "bid": "float", "n_legs": "integer"}
        schemas = {name: table.schema() for name, table in module._table_insts.items()}
        assert schemas["flat"] == schemas["flat_list"] == schemas["flat_basket"] == schemas["both"] == flat
        assert schemas["spreads"] == {"symbol": "string", "spread": "float"}
        # A list the node returns is unrolled, as a list channel is.
        assert schemas["doubled"] == schemas["plain"]
        assert isinstance(module._encoders["flat"], PspRowsEncoder)
        assert module._source(None, "flat").tstype.typ is _FlatQuote
        # The channel's own type, which every other module is given, is as declared.
        assert _Channels.get_outer_type("flat").typ is _Quote

    def test_a_type_with_no_fields_still_needs_its_columns(self):
        with pytest.raises(TypeError, match="Channel 'undeclared' cannot be shown in Perspective: .*dict.*PerspectiveTransforms.columns"):
            self._module("undeclared")
