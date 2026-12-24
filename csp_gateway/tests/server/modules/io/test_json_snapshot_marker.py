"""JSON snapshots of channels marked `Snapshot()`, whose records are not `GatewayStruct`."""

import dataclasses
from datetime import datetime, timedelta
from pathlib import Path
from typing import Annotated

import csp
import meteorjson
import msgspec
import numpy as np
import pytest
from csp import ts
from pydantic import BaseModel, ConfigDict, Field, computed_field

from csp_gateway import (
    AddChannelsToGraphOutput,
    Gateway,
    GatewayChannels,
    GatewayModule,
    GatewayStruct,
    Identity,
    ReadWriteMode,
    ReplayEngineJSON,
    Snapshot,
)

_START = datetime(2020, 1, 1)


@dataclasses.dataclass
class _Order:
    order_id: str = ""
    quantity: int = 0
    created: datetime | None = None


class _Fill(csp.Struct):
    id: str
    quantity: int
    note: object


class _Mark(msgspec.Struct):
    symbol: str = ""
    price: float = 0.0


class _Model(BaseModel):
    id: str = ""
    timestamp: datetime | None = None
    x: int = 0


class _Quote(GatewayStruct):
    bid: float = 0.0


@dataclasses.dataclass
class _LateField:
    x: int = 0
    y: int = dataclasses.field(default=7, init=False)


class _Aliased(BaseModel):
    x: int = Field(0, alias="ex")


class _SerializedAs(BaseModel):
    model_config = ConfigDict(serialize_by_alias=True)
    x: int = Field(0, serialization_alias="out")


class _Hidden(BaseModel):
    x: int = Field(0, exclude=True)


@dataclasses.dataclass
class _HoldsAliased:
    inner: list[_Aliased] | None = None


class _Computed(BaseModel):
    model_config = ConfigDict(extra="forbid")
    x: int = 0

    @computed_field
    @property
    def double(self) -> int:
        return self.x * 2


class _Channels(GatewayChannels):
    orders: Annotated[ts[_Order], Snapshot(), Identity(id="order_id", timestamp="created")] = None
    fills: Annotated[ts[list[_Fill]], Snapshot()] = None
    marks: Annotated[dict[str, ts[_Mark]], Snapshot()] = None
    models: Annotated[ts[_Model], Snapshot()] = None
    unmarked: ts[_Order] = None
    quotes: Annotated[ts[_Quote], Snapshot()] = None

    def dynamic_keys(self):
        return {_Channels.marks: ["a", "b"]}


_RECORDED = ("orders", "fills", "marks", "models", "quotes")
_CREATED = datetime(2019, 6, 1, 12, 0)


class _Sets(GatewayModule):
    fills: list = [[_Fill(id="f-1", quantity=1), _Fill(id="f-2", quantity=2)]]

    def connect(self, channels):
        channels.set_channel(_Channels.orders, csp.const(_Order("o-1", 5, _CREATED)))
        channels.set_channel(_Channels.fills, csp.const(self.fills[0]))
        channels.set_channel(_Channels.marks, csp.const(_Mark("A", 1.5)), "a")
        channels.set_channel(_Channels.marks, csp.const(_Mark("B", 2.5)), "b")
        channels.set_channel(_Channels.models, csp.const(_Model(id="m-1", timestamp=_CREATED, x=3)))
        channels.set_channel(_Channels.unmarked, csp.const(_Order("u-1")))
        channels.set_channel(_Channels.quotes, csp.const(_Quote(id="q-1", bid=1.5)))


def _write(tmpdir, setter=None, **options):
    file = str(tmpdir.join("snapshot.json"))
    writer = ReplayEngineJSON(filename=file, read_write_mode=ReadWriteMode.WRITE, **options)
    csp.run(Gateway(modules=[setter or _Sets(), writer], channels=_Channels()).graph, starttime=_START, endtime=timedelta(1))
    return file


def _replay(file, **options):
    reader = ReplayEngineJSON(
        selection=list(_RECORDED), filename=file, read_write_mode=ReadWriteMode.READ, start_writing=datetime(2099, 1, 1), **options
    )
    output = AddChannelsToGraphOutput(selection=["orders", "fills", "models", "quotes"])
    out = csp.run(Gateway(modules=[reader, output], channels=_Channels()).graph, starttime=_START, endtime=timedelta(1))
    return {name: [value for _, value in ticks] for name, ticks in out.items()}


class TestSnapshotMarker:
    def test_marked_channels_are_in_the_snapshot_model(self):
        assert _Channels._snapshot_model.model_fields.keys() == {*_RECORDED, "csp_engine_timestamp"}
        # Those recorded because they are marked: a GatewayStruct channel is recorded anyway.
        assert _Channels._marked_snapshots == {"orders", "fills", "marks", "models"}

    def test_records_are_written(self, tmpdir):
        (line,) = Path(_write(tmpdir)).read_text().splitlines()
        written = meteorjson.loads(line)
        assert written["orders"] == {"order_id": "o-1", "quantity": 5, "created": "2019-06-01T12:00:00"}
        assert written["fills"] == [{"id": "f-1", "quantity": 1}, {"id": "f-2", "quantity": 2}]
        assert written["marks"] == {"a": {"symbol": "A", "price": 1.5}, "b": {"symbol": "B", "price": 2.5}}
        assert written["models"]["x"] == 3 and written["quotes"]["bid"] == 1.5
        assert "unmarked" not in written

    def test_records_are_replayed(self, tmpdir):
        out = _replay(_write(tmpdir))
        assert out["orders"] == [_Order("o-1", 5, _CREATED)]
        assert out["fills"] == [[_Fill(id="f-1", quantity=1), _Fill(id="f-2", quantity=2)]]
        assert out["models"] == [_Model(id="m-1", timestamp=_CREATED, x=3)]
        assert (out["quotes"][0].id, out["quotes"][0].bid) == ("q-1", 1.5)

    def test_a_replay_gives_new_ids_and_timestamps_where_a_channel_declares_them(self, tmpdir):
        out = _replay(_write(tmpdir), subscribe_with_struct_id=False, subscribe_with_struct_timestamp=False)
        (order,) = out["orders"]
        assert order.order_id not in ("o-1", "") and order.created != _CREATED and order.quantity == 5
        # With no Identity, a record is replayed as it was recorded: nothing is renewed, and nothing is taken off it.
        assert out["fills"] == [[_Fill(id="f-1", quantity=1), _Fill(id="f-2", quantity=2)]]
        assert out["models"] == [_Model(id="m-1", timestamp=_CREATED, x=3)]
        assert out["quotes"][0].id != "q-1"

    def test_a_cycle_is_written_without_a_record_json_has_no_form_for(self, tmpdir, caplog):
        setter = _Sets(fills=[[_Fill(id="f-1", note=object())]])
        with caplog.at_level("ERROR"):
            (line,) = Path(_write(tmpdir, setter)).read_text().splitlines()
        written = meteorjson.loads(line)
        assert "Snapshots are written without ['fills']" in caplog.text
        # Only the channel that could not be written is left out of the cycle.
        assert written["quotes"]["bid"] == 1.5 and written.get("fills") is None
        assert written["orders"]["order_id"] == "o-1" and written["marks"]["a"]["symbol"] == "A"

    def test_an_unmarked_snapshot_failure_still_raises(self, tmpdir):
        class Odd(GatewayStruct):
            thing: object = None

        class Channels(GatewayChannels):
            odd: ts[Odd] = None

        class Sets(GatewayModule):
            def connect(self, channels):
                channels.set_channel(Channels.odd, csp.const(Odd(thing=object())))

        writer = ReplayEngineJSON(filename=str(tmpdir.join("odd.json")), read_write_mode=ReadWriteMode.WRITE)
        with pytest.raises(Exception, match="serialize"):
            csp.run(Gateway(modules=[Sets(), writer], channels=Channels()).graph, starttime=_START, endtime=timedelta(1))

    def test_a_channel_that_cannot_be_written_is_reported_once(self, tmpdir, caplog):
        class Repeats(GatewayModule):
            def connect(self, channels):
                bad = csp.curve(list[_Fill], [(timedelta(seconds=i + 1), [_Fill(id=f"f-{i}", note=object())]) for i in range(3)])
                channels.set_channel(_Channels.fills, bad)
                channels.set_channel(_Channels.quotes, csp.curve(_Quote, [(timedelta(seconds=i + 1), _Quote(bid=float(i))) for i in range(3)]))

        with caplog.at_level("ERROR"):
            lines = Path(_write(tmpdir, Repeats())).read_text().splitlines()
        assert [meteorjson.loads(line)["quotes"]["bid"] for line in lines] == [0.0, 1.0, 2.0]
        assert caplog.text.count("Snapshots are written without ['fills']") == 1

    def test_a_failure_of_another_channel_is_raised_and_blames_no_marked_one(self, tmpdir, caplog):
        class Odd(GatewayStruct):
            thing: object = None

        class Channels(GatewayChannels):
            odd: ts[Odd] = None
            orders: Annotated[ts[_Order], Snapshot()] = None

        class Sets(GatewayModule):
            def connect(self, channels):
                channels.set_channel(Channels.odd, csp.const(Odd(thing=object())))
                channels.set_channel(Channels.orders, csp.const(_Order("o-9")))

        writer = ReplayEngineJSON(filename=str(tmpdir.join("odd.json")), read_write_mode=ReadWriteMode.WRITE)
        with caplog.at_level("ERROR"), pytest.raises(Exception, match="serialize"):
            csp.run(Gateway(modules=[Sets(), writer], channels=Channels()).graph, starttime=_START, endtime=timedelta(1))
        assert "Snapshots are written without" not in caplog.text

    def test_each_record_of_a_list_is_given_a_new_id(self, tmpdir):
        class Listed(GatewayChannels):
            quotes: ts[list[_Quote]] = None
            orders: Annotated[ts[list[_Order]], Snapshot(), Identity(id="order_id")] = None

        class Sets(GatewayModule):
            def connect(self, channels):
                channels.set_channel(Listed.quotes, csp.const([_Quote(id="q-1"), _Quote(id="q-2")]))
                channels.set_channel(Listed.orders, csp.const([_Order("o-1"), _Order("o-2")]))

        file = str(tmpdir.join("listed.json"))
        writer = ReplayEngineJSON(filename=file, read_write_mode=ReadWriteMode.WRITE)
        csp.run(Gateway(modules=[Sets(), writer], channels=Listed()).graph, starttime=_START, endtime=timedelta(1))
        reader = ReplayEngineJSON(
            filename=file, read_write_mode=ReadWriteMode.READ, start_writing=datetime(2099, 1, 1), subscribe_with_struct_id=False
        )
        output = AddChannelsToGraphOutput(selection=["quotes", "orders"])
        out = csp.run(Gateway(modules=[reader, output], channels=Listed()).graph, starttime=_START, endtime=timedelta(1))
        (quotes,), (orders,) = ([value for _, value in out[name]] for name in ("quotes", "orders"))
        assert len({quote.id for quote in quotes} - {"q-1", "q-2"}) == 2
        assert len({order.order_id for order in orders} - {"o-1", "o-2"}) == 2

    def test_a_replay_that_renews_ids_refuses_records_that_cannot_be_changed(self, tmpdir):
        @dataclasses.dataclass(frozen=True)
        class Frozen:
            id: str = ""

        class Channels(GatewayChannels):
            frozen: Annotated[ts[Frozen], Snapshot(), Identity()] = None

        reader = ReplayEngineJSON(
            filename=str(tmpdir.join("none.json")),
            read_write_mode=ReadWriteMode.READ,
            start_writing=datetime(2099, 1, 1),
            subscribe_with_struct_id=False,
        )
        Path(str(tmpdir.join("none.json"))).write_text("")
        with pytest.raises(
            TypeError, match="Channel 'frozen' is replayed with a new id or timestamp for each record, and a Frozen cannot be changed"
        ):
            csp.run(Gateway(modules=[reader], channels=Channels()).graph, starttime=_START, endtime=timedelta(1))

    def test_the_records_of_a_dict_basket_are_given_new_ids(self, tmpdir):
        class Basket(GatewayChannels):
            quotes: dict[str, ts[_Quote]] = None
            orders: Annotated[dict[str, ts[list[_Order]]], Snapshot(), Identity(id="order_id")] = None

            def dynamic_keys(self):
                return {Basket.quotes: ["a", "b"], Basket.orders: ["a"]}

        class Sets(GatewayModule):
            def connect(self, channels):
                channels.set_channel(Basket.quotes, csp.const(_Quote(id="q-a")), "a")
                channels.set_channel(Basket.quotes, csp.const(_Quote(id="q-b")), "b")
                channels.set_channel(Basket.orders, csp.const([_Order("o-1"), _Order("o-2")]), "a")

        file = str(tmpdir.join("basket.json"))
        writer = ReplayEngineJSON(filename=file, read_write_mode=ReadWriteMode.WRITE)
        csp.run(Gateway(modules=[Sets(), writer], channels=Basket()).graph, starttime=_START, endtime=timedelta(1))

        def replay(**options):
            reader = ReplayEngineJSON(filename=file, read_write_mode=ReadWriteMode.READ, start_writing=datetime(2099, 1, 1), **options)
            output = AddChannelsToGraphOutput(selection=["quotes", "orders"])
            out = csp.run(Gateway(modules=[reader, output], channels=Basket()).graph, starttime=_START, endtime=timedelta(1))
            records = [value for ticks in out.values() for _, value in ticks]
            quotes = sorted(record.id for record in records if isinstance(record, _Quote))
            orders = sorted(order.order_id for record in records if isinstance(record, list) for order in record)
            return quotes, orders

        assert replay() == (["q-a", "q-b"], ["o-1", "o-2"])
        quotes, orders = replay(subscribe_with_struct_id=False)
        assert len(set(quotes) - {"q-a", "q-b"}) == 2 and len(set(orders) - {"o-1", "o-2"}) == 2

    def test_a_replay_that_renews_ids_refuses_a_gateway_struct_that_cannot_be_changed(self, tmpdir):
        class Frozen(GatewayStruct):
            model_config = ConfigDict(frozen=True)
            x: int = 0

        class Channels(GatewayChannels):
            frozen: dict[str, ts[Frozen]] = None

            def dynamic_keys(self):
                return {Channels.frozen: ["a"]}

        file = tmpdir.join("frozen.json")
        Path(str(file)).write_text("")
        options = {"filename": str(file), "read_write_mode": ReadWriteMode.READ, "start_writing": datetime(2099, 1, 1)}
        with pytest.raises(
            TypeError, match="Channel 'frozen' is replayed with a new id or timestamp for each record, and a Frozen cannot be changed"
        ):
            csp.run(
                Gateway(modules=[ReplayEngineJSON(subscribe_with_struct_id=False, **options)], channels=Channels()).graph,
                starttime=_START,
                endtime=timedelta(1),
            )
        # Replayed with the ids it was recorded with, nothing has to change it.
        csp.run(Gateway(modules=[ReplayEngineJSON(**options)], channels=Channels()).graph, starttime=_START, endtime=timedelta(1))

    def test_a_dict_basket_is_replayed(self, tmpdir):
        file = _write(tmpdir)
        reader = ReplayEngineJSON(selection=["marks"], filename=file, read_write_mode=ReadWriteMode.READ, start_writing=datetime(2099, 1, 1))
        output = AddChannelsToGraphOutput(selection=["marks"])
        out = csp.run(Gateway(modules=[reader, output], channels=_Channels()).graph, starttime=_START, endtime=timedelta(1))
        marks = {key: [value for _, value in ticks] for key, ticks in out.items() if "marks" in str(key)}
        assert sorted(mark for ticks in marks.values() for mark in map(repr, ticks)) == sorted(map(repr, [_Mark("A", 1.5), _Mark("B", 2.5)]))

    @pytest.mark.parametrize(
        ("record_type", "match"),
        [
            (_Aliased, r"its field 'x' is written as 'x' and read as \['ex'\]"),
            (_SerializedAs, r"its field 'x' is written as 'out' and read as \['x'\]"),
            (_Hidden, "its field 'x' is left out of what is written"),
            (_Computed, r"its computed fields \['double'\]"),
            (_HoldsAliased, "it holds a _Aliased, and its field 'x' is written as 'x'"),
        ],
    )
    def test_a_marked_type_has_to_read_back_what_it_writes(self, record_type, match):
        with pytest.raises(TypeError, match=f"would not be read back as it is written: {match}"):
            type("Bad", (GatewayChannels,), {"__annotations__": {"channel": Annotated[ts[record_type], Snapshot()]}, "channel": None})

    def test_a_model_read_by_name_or_by_its_alias_is_accepted(self):
        class ByName(BaseModel):
            model_config = ConfigDict(populate_by_name=True)
            x: int = Field(0, alias="ex")

        class Channels(GatewayChannels):
            by_name: Annotated[ts[ByName], Snapshot()] = None

            late: Annotated[ts[_LateField], Snapshot()] = None

        # A dataclass field that is not set when it is made is written, and comes back as its default.
        assert {"by_name", "late"} <= Channels._snapshot_model.model_fields.keys()

    def test_a_type_refused_for_what_it_refers_to_is_accepted_once_that_is_defined(self):
        namespace = {}
        exec("import dataclasses\n@dataclasses.dataclass\nclass Refers:\n    later: 'Later' = None", namespace)  # noqa: S102
        refers = namespace["Refers"]
        refers.__module__ = __name__
        annotations = {"channel": Annotated[ts[refers], Snapshot()]}
        with pytest.raises(TypeError, match="refers to a type that is not defined yet"):
            type("Bad", (GatewayChannels,), {"__annotations__": annotations, "channel": None})
        globals()["Later"] = int
        try:
            good = type("Good", (GatewayChannels,), {"__annotations__": annotations, "channel": None})
        finally:
            del globals()["Later"]
        assert "channel" in good._snapshot_model.model_fields

    def test_a_marker_has_to_be_made(self):
        with pytest.raises(TypeError, match=r"Bad.channel is annotated with the class Snapshot, and takes one made from it: Snapshot\(\)"):
            type("Bad", (GatewayChannels,), {"__annotations__": {"channel": Annotated[ts[_Order], Snapshot]}, "channel": None})

    def test_a_marked_type_has_to_be_written_as_json(self):
        @dataclasses.dataclass
        class Sized:
            sizes: np.ndarray = None

        with pytest.raises(TypeError, match=r"Bad.sized is marked Snapshot\(\), and Sized cannot be written as JSON"):

            class Bad(GatewayChannels):
                sized: Annotated[ts[Sized], Snapshot()] = None

    @pytest.mark.parametrize(
        "annotation", [Annotated[ts[int], Snapshot()], Annotated[ts[list[str]], Snapshot()], Annotated[dict[str, ts[dict]], Snapshot()]]
    )
    def test_a_marked_type_has_to_be_a_record_type(self, annotation):
        with pytest.raises(TypeError, match=r"Bad.channel is marked Snapshot\(\), and .* is not a pydantic model, dataclass"):
            type("Bad", (GatewayChannels,), {"__annotations__": {"channel": annotation}, "channel": None})
