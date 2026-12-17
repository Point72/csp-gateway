import time
from datetime import UTC, datetime, timedelta
from typing import Annotated

import csp
import pytest
from csp import ts

from csp_gateway import (
    ChannelSelection,
    EngineTransforms,
    Gateway,
    GatewayChannels,
    GatewayModule,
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
        out = _run(EngineTransforms.sample(timedelta(seconds=2)), *quotes, seconds=12)
        # The last record of each interval, and nothing for the intervals after the last tick.
        assert [(time, quote.bid) for time, quote in out] == [(timedelta(seconds=2), 2.0), (timedelta(seconds=4), 4.0), (timedelta(seconds=6), 5.0)]

    def test_conflate(self):
        quotes = [_Quote(symbol="A", bid=1.0), _Quote(symbol="B", bid=2.0), _Quote(symbol="A", bid=3.0), _Quote(symbol="A", bid=4.0)]
        out = _run(EngineTransforms.conflate("symbol", timedelta(seconds=3)), *quotes, seconds=9)
        # In the order they last ticked.
        assert [(time, quote.symbol, quote.bid) for time, quote in out] == [
            (timedelta(seconds=3), "B", 2.0),
            (timedelta(seconds=3), "A", 3.0),
            (timedelta(seconds=6), "A", 4.0),
        ]

    def test_conflate_by_several_attributes(self):
        quotes = [_Quote(symbol="A", venue="X", bid=1.0), _Quote(symbol="A", venue="Y", bid=2.0), _Quote(symbol="A", venue="X", bid=3.0)]
        out = _run(EngineTransforms.conflate(("symbol", "venue"), timedelta(seconds=5)), *quotes)
        assert [(quote.venue, quote.bid) for _, quote in out] == [("Y", 2.0), ("X", 3.0)]

    def test_conflate_by_what_a_record_lacks_or_cannot_be_keyed_by(self):
        @csp.graph
        def graph():
            flat = csp.curve(_FlatQuote, [(timedelta(seconds=1), _FlatQuote(bid=1.0)), (timedelta(seconds=2), _FlatQuote(bid=2.0))])
            dicts = csp.curve(
                dict,
                [(timedelta(seconds=1), {"symbol": "A", "n": 1}), (timedelta(seconds=2), {"symbol": "A", "n": 2}), (timedelta(seconds=2), {"n": 3})],
            )
            lists = csp.curve(
                _Quote, [(timedelta(seconds=1), _Quote(symbol="A", legs=[1.0])), (timedelta(seconds=2), _Quote(symbol="B", legs=[1.0]))]
            )
            csp.add_graph_output("unset", EngineTransforms.conflate("symbol", timedelta(seconds=5)).apply(flat))
            csp.add_graph_output("dicts", EngineTransforms.conflate("symbol", timedelta(seconds=5)).apply(dicts))
            csp.add_graph_output("lists", EngineTransforms.conflate("legs", timedelta(seconds=5)).apply(lists))

        out = csp.run(graph, starttime=_START, endtime=timedelta(seconds=10))
        assert [quote.bid for _, quote in out["unset"]] == [2.0]
        assert [record["n"] for _, record in out["dicts"]] == [2, 3]
        assert [quote.symbol for _, quote in out["lists"]] == ["B"]

    @pytest.mark.parametrize("make", [EngineTransforms.sample, lambda interval: EngineTransforms.conflate("symbol", interval)])
    def test_an_interval_has_to_be_positive(self, make):
        with pytest.raises(ValueError, match="The interval of an engine transform has to be positive"):
            make(timedelta(0))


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

    def test_ticks_reach_the_tables_transformed(self):
        class Ticks(GatewayModule):
            def connect(self, channels):
                first, again, other = _Quote(symbol="A", bid=1.0, legs=[1.0]), _Quote(symbol="A", bid=2.0), _Quote(symbol="B", bid=3.0)
                channels.set_channel(_Channels.flat, csp.const(first))
                channels.set_channel(_Channels.flat_list, csp.const([first, other]))
                channels.set_channel(_Channels.flat_basket, csp.const(first), "a")
                channels.set_channel(_Channels.flat_basket, csp.const(other), "b")
                channels.set_channel(_Channels.spreads, csp.const(other))
                channels.set_channel(
                    _Channels.both, csp.curve(_Quote, [(timedelta(milliseconds=10 * (i + 1)), q) for i, q in enumerate((first, other, again))])
                )

        names = ("flat", "flat_list", "flat_basket", "spreads", "both")
        module = MountPerspectiveTables(
            channel_selection=ChannelSelection(include=list(names)), default_limit=10, update_interval=timedelta(milliseconds=50)
        )
        gateway = Gateway(modules=[Ticks(), module], channels=_Channels())
        csp.run(gateway.graph, starttime=datetime.now(UTC), endtime=timedelta(milliseconds=1500), realtime=True)
        tables = module._table_insts
        deadline = time.monotonic() + 10
        while not all(tables[name].size() for name in names):
            assert time.monotonic() < deadline, {name: tables[name].size() for name in names}
            time.sleep(0.05)
        rows = {name: tables[name].view().to_records() for name in names}
        assert rows["flat"] == [{"symbol": "A", "bid": 1.0, "n_legs": 1}]
        assert rows["flat_list"] == [{"symbol": "A", "bid": 1.0, "n_legs": 1}, {"symbol": "B", "bid": 3.0, "n_legs": 0}]
        assert sorted(row["symbol"] for row in rows["flat_basket"]) == ["A", "B"]
        assert rows["spreads"] == [{"symbol": "B", "spread": 1.5}]
        # Conflated by symbol over a second, then flattened: the last of each, in the order they last ticked.
        assert rows["both"] == [{"symbol": "B", "bid": 3.0, "n_legs": 0}, {"symbol": "A", "bid": 2.0, "n_legs": 0}]

    def test_a_type_with_no_fields_still_needs_its_columns(self):
        with pytest.raises(TypeError, match="Channel 'undeclared' cannot be shown in Perspective: .*dict.*PerspectiveTransforms.columns"):
            self._module("undeclared")
