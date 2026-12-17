"""Tests of `csp_gateway.utils.struct.psp_rows`: Perspective rows of record types that are not pydantic models."""

import dataclasses
import time
from datetime import UTC, date, datetime, timedelta
from enum import Enum
from typing import Annotated

import csp
import msgspec
import numpy as np
import pyarrow
import pytest
from csp import ts
from csp.typing import Numpy1DArray
from perspective import Server
from pydantic import Field

from csp_gateway import Column, Gateway, GatewayChannels, GatewayModule, GatewayStruct, MountPerspectiveTables, PerspectiveTransforms, TableConfig
from csp_gateway.server.modules.web.perspective import _encoder_for, apply_batch
from csp_gateway.utils.struct.psp import PspArrowEncoder
from csp_gateway.utils.struct.psp_rows import PspRowsEncoder, row_fields

_WHEN = datetime(2026, 11, 23, 9, 30, tzinfo=UTC)


class _Side(Enum):
    BUY = 1
    SELL = 2


@dataclasses.dataclass
class _DataLeg:
    symbol: str = dataclasses.field(default="", metadata={"description": "The ticker."})
    quantity: float = 0.0


@dataclasses.dataclass
class _DataOrder:
    """An order, as a dataclass."""

    account: str
    side: _Side = _Side.BUY
    price: float | None = dataclasses.field(default=None, metadata={"description": "Limit price."})
    live: Annotated[bool, Field(description="Whether it is working.")] | None = True
    when: datetime | None = None
    day: date | None = None
    tags: list[str] = dataclasses.field(default_factory=list)
    leg: _DataLeg | None = None
    legs: list[_DataLeg] = dataclasses.field(default_factory=list)
    params: dict = dataclasses.field(default_factory=dict)
    weights: dict[str, float] = dataclasses.field(default_factory=dict)
    venue: str | _Side = "XNAS"
    handler: object = None
    _private: int = 0


@dataclasses.dataclass(slots=True)
class _Slotted:
    name: str
    size: int = 0


class _CspLeg(csp.Struct):
    symbol: str
    quantity: float


class _CspOrder(csp.Struct):
    account: str
    side: _Side
    price: float
    tags: [str]
    leg: _CspLeg
    legs: list[_CspLeg]
    sizes: Numpy1DArray[float]


class _SpecLeg(msgspec.Struct):
    symbol: Annotated[str, msgspec.Meta(description="The ticker.")]
    quantity: float = 0.0


class _SpecOrder(msgspec.Struct):
    account: str
    side: _Side = _Side.BUY
    price: float | None = None
    tags: list[str] = []
    leg: _SpecLeg | None = None
    legs: list[_SpecLeg] = []


class _Undocumented:
    pass


@dataclasses.dataclass
class _Node:
    name: str
    parent: "_Node | None" = None
    children: "list[_Node]" = dataclasses.field(default_factory=list)


@dataclasses.dataclass
class _HoldsStruct:
    name: str
    inner: "_Inner | None" = None


class _Inner(GatewayStruct):
    n: int = 0


def _rows(encoder, records, **kwargs):
    return encoder.encode(records, **kwargs).to_pylist()


class TestRowFields:
    def test_the_fields_of_each_record_type(self):
        assert list(row_fields(_DataLeg)) == ["symbol", "quantity"]
        assert row_fields(_CspLeg) == {"symbol": str, "quantity": float}
        assert list(row_fields(_SpecLeg)) == ["symbol", "quantity"]
        assert row_fields(_Inner).keys() == {"id", "timestamp", "n"}
        # A dataclass's annotations are resolved, as a forward reference is here.
        assert row_fields(_HoldsStruct)["inner"] == _Inner | None

    @pytest.mark.parametrize("cls", [_Undocumented, dict, int, list[int], None])
    def test_other_types_have_none(self, cls):
        assert row_fields(cls) is None


class TestDataclassRows:
    def test_columns_follow_the_fields(self):
        encoder = _encoder_for(_DataOrder, None)
        assert isinstance(encoder, PspRowsEncoder)
        leg = pyarrow.struct([("symbol", pyarrow.string()), ("quantity", pyarrow.float64())])
        assert encoder.schema == pyarrow.schema(
            [
                ("account", pyarrow.string()),
                ("side", pyarrow.string()),
                ("price", pyarrow.float64()),
                ("live", pyarrow.bool_()),
                ("when", pyarrow.timestamp("us", tz="UTC")),
                ("day", pyarrow.date32()),
                ("tags", pyarrow.list_(pyarrow.string())),
                ("leg", leg),
                ("legs", pyarrow.list_(leg)),
                ("params", pyarrow.string()),
                ("weights", pyarrow.map_(pyarrow.string(), pyarrow.float64())),
                ("venue", pyarrow.string()),
            ]
        )

    def test_rows(self):
        order = _DataOrder(
            "A",
            _Side.SELL,
            1.5,
            when=_WHEN,
            day=date(2026, 11, 23),
            tags=["x", "y"],
            leg=_DataLeg("S", 2.0),
            legs=[_DataLeg("T", 3.0), _DataLeg("U")],
            params={"limit": 1, "nested": {"a": [1]}},
            weights={"a": 0.5},
            venue=_Side.BUY,
        )
        rows = _rows(_encoder_for(_DataOrder, None), [order, _DataOrder("B"), None])
        assert rows[0] == {
            "account": "A",
            "side": "SELL",
            "price": 1.5,
            "live": True,
            "when": _WHEN,
            "day": date(2026, 11, 23),
            "tags": ["x", "y"],
            "leg": {"symbol": "S", "quantity": 2.0},
            "legs": [{"symbol": "T", "quantity": 3.0}, {"symbol": "U", "quantity": 0.0}],
            "params": '{"limit":1,"nested":{"a":[1]}}',
            "weights": [("a", 0.5)],
            "venue": "BUY",
        }
        assert (rows[1]["account"], rows[1]["price"], rows[1]["leg"], rows[1]["legs"], rows[1]["venue"]) == ("B", None, None, [], "XNAS")
        assert set(rows[2].values()) == {None}

    def test_a_table_of_them(self):
        encoder = _encoder_for(_DataOrder, None)
        table = Server().new_local_client().table(encoder.empty_ipc(), index="account", list_flatten="stringify")
        table.update(encoder.encode_ipc([_DataOrder("A", leg=_DataLeg("S", 2.0)), _DataOrder("B")]))
        assert table.size() == 2
        assert {"leg.symbol": "string", "legs": "string", "side": "string"}.items() <= table.schema().items()
        assert [row["leg.symbol"] for row in table.view().to_records()] == ["S", None]

    def test_exclusions(self):
        encoder = _encoder_for(_DataOrder, {"params": True, "leg": {"quantity"}, "legs": {"symbol": True}, "tags": {"x"}})
        assert "params" not in encoder.schema.names and "tags" not in encoder.schema.names
        assert encoder.schema.field("leg").type == pyarrow.struct([("symbol", pyarrow.string())])
        assert encoder.schema.field("legs").type == pyarrow.list_(pyarrow.struct([("quantity", pyarrow.float64())]))

    def test_fields_with_no_column_are_dropped(self, caplog):
        with caplog.at_level("WARNING"):
            encoder = _encoder_for(_DataOrder, None)
        assert "handler" not in encoder.schema.names and "_private" not in encoder.schema.names
        assert "_DataOrder.handler" in caplog.text and "_private" not in caplog.text

    def test_a_slotted_dataclass(self):
        assert _rows(_encoder_for(_Slotted, None), [_Slotted("a", 1)]) == [{"name": "a", "size": 1}]

    def test_a_model_held_in_a_dataclass(self):
        rows = _rows(_encoder_for(_HoldsStruct, {"inner": {"id", "timestamp"}}), [_HoldsStruct("a", _Inner(n=2)), _HoldsStruct("b")])
        assert rows == [{"name": "a", "inner": {"n": 2}}, {"name": "b", "inner": None}]

    def test_metadata(self):
        described = {"price": "Limit price.", "live": "Whether it is working.", "leg.symbol": "The ticker.", "legs.symbol": "The ticker."}
        columns = {name: {"description": description} for name, description in described.items()}
        encoder = _encoder_for(_DataOrder, None)
        assert encoder.metadata() == {"description": "An order, as a dataclass.", "columns": columns}
        Server().new_local_client().table(encoder.empty_ipc(), metadata=encoder.metadata(), list_flatten="cartesian")
        assert _encoder_for(_DataOrder, {"leg", "legs", "price", "live"}).metadata() == {"description": "An order, as a dataclass."}
        assert _encoder_for(_Slotted, None).metadata() == {}
        declared = PerspectiveTransforms.columns(symbol=Column(str, description="Declared."), quantity=str).encoder(_DataLeg)
        assert declared.metadata() == {"columns": {"symbol": {"description": "Declared."}}}
        spec = {"leg.symbol": {"description": "The ticker."}, "legs.symbol": {"description": "The ticker."}}
        assert _encoder_for(_SpecOrder, None).metadata() == {"columns": spec}
        assert _encoder_for(_HoldsStruct, None).metadata() == {}

    def test_a_value_of_another_type_names_its_column(self):
        with pytest.raises(TypeError, match="Column 'quantity' of _DataLeg does not hold its declared type"):
            _encoder_for(_DataLeg, None).encode([_DataLeg("S", "many")])


class TestCspStructRows:
    def test_rows(self):
        full = _CspOrder(
            account="A",
            side=_Side.SELL,
            price=1.5,
            tags=["x"],
            leg=_CspLeg(symbol="S", quantity=2.0),
            legs=[_CspLeg(symbol="T")],
            sizes=np.array([1.0, 2.0]),
        )
        encoder = _encoder_for(_CspOrder, None)
        assert isinstance(encoder, PspRowsEncoder)
        assert encoder.schema.field("sizes").type == pyarrow.list_(pyarrow.float64())
        rows = _rows(encoder, [full, _CspOrder(account="B")])
        assert rows[0] == {
            "account": "A",
            "side": "SELL",
            "price": 1.5,
            "tags": ["x"],
            "leg": {"symbol": "S", "quantity": 2.0},
            "legs": [{"symbol": "T", "quantity": None}],
            "sizes": [1.0, 2.0],
        }
        # Unset fields are null.
        assert rows[1] == {"account": "B", "side": None, "price": None, "tags": None, "leg": None, "legs": None, "sizes": None}

    def test_a_partial_batch_leaves_out_what_its_first_record_leaves_unset(self):
        encoder = _encoder_for(_CspOrder, None)
        records = [_CspOrder(account="A", price=2.0), _CspOrder(account="B", price=3.0, tags=["dropped"])]
        table = encoder.encode(records, partial=True)
        assert table.column_names == ["account", "price"]
        assert encoder.encode(records).column_names == encoder.schema.names

        psp_table = Server().new_local_client().table(encoder.empty_ipc(), index="account", list_flatten="stringify")
        psp_table.update(encoder.encode_ipc([_CspOrder(account="A", price=1.0, tags=["kept"])]))
        psp_table.update(encoder.encode_ipc(records[:1], partial=True))
        (row,) = psp_table.view().to_records()
        assert (row["price"], row["tags"]) == (2.0, '["kept"]')

    def test_a_partial_update_keeps_the_value_of_a_declared_column(self):
        encoder = PerspectiveTransforms.stringify_lists().encoder(_CspOrder)
        table = Server().new_local_client().table(encoder.empty_ipc(), index="account", list_flatten="stringify")
        table.update(encoder.encode_ipc([_CspOrder(account="A", price=1.0, tags=["kept"])], partial=True))
        table.update(encoder.encode_ipc([_CspOrder(account="A", price=2.0)], partial=True))
        (row,) = table.view().to_records()
        assert (row["price"], row["tags"]) == (2.0, "[kept]")

    def test_a_computed_index_is_sent_with_every_partial_update(self):
        key = Column(str, lambda order: f"{order.account}/{order.price:g}")
        encoder = PerspectiveTransforms.columns(side=key).encoder(_CspOrder, {"tags", "legs", "sizes"})
        table = Server().new_local_client().table(encoder.empty_ipc(), index="side")
        for order in (_CspOrder(account="A", price=1.0), _CspOrder(account="B", price=1.0), _CspOrder(account="A", price=1.0)):
            table.update(encoder.encode_ipc([order], partial=True))
        assert sorted(row["side"] for row in table.view().to_records()) == ["A/1", "B/1"]

    def test_transforms_apply(self):
        encoder = PerspectiveTransforms.stringify_lists(separator="|", front="", end="").encoder(_CspOrder)
        assert _rows(encoder, [_CspOrder(account="A", tags=["x", "y"]), _CspOrder(account="B")])[0]["tags"] == "x|y"
        assert encoder.schema.field("legs").type == _encoder_for(_CspOrder, None).schema.field("legs").type
        summed = PerspectiveTransforms.columns(legs=Column(float, lambda order: sum(leg.quantity for leg in order.legs)), n=int).encoder(_CspOrder)
        assert summed.schema.names == ["account", "side", "price", "tags", "leg", "legs", "sizes", "n"]
        (row,) = _rows(summed, [_CspOrder(account="A", legs=[_CspLeg(quantity=1.0), _CspLeg(quantity=2.5)])])
        assert (row["legs"], row["n"]) == (3.5, None)


class TestUnreadableTypes:
    def test_annotations_that_cannot_be_resolved(self):
        @dataclasses.dataclass
        class Dangling:
            other: "NotDefinedAnywhere"  # noqa: F821

        with pytest.raises(TypeError, match="The annotations of Dangling cannot be resolved: name 'NotDefinedAnywhere'"):
            _encoder_for(Dangling, None)

    def test_a_record_type_that_holds_itself(self, caplog):
        with caplog.at_level("WARNING"):
            encoder = _encoder_for(_Node, None)
        # An Arrow type cannot hold itself, so the fields that would make it are left out.
        assert encoder.schema.names == ["name"]
        assert "_Node.parent" in caplog.text and "_Node.children" in caplog.text
        assert _rows(encoder, [_Node("a", children=[_Node("b")])]) == [{"name": "a"}]


class TestMsgspecRows:
    def test_rows(self):
        encoder = _encoder_for(_SpecOrder, None)
        assert isinstance(encoder, PspRowsEncoder)
        rows = _rows(encoder, [_SpecOrder("A", _Side.SELL, 1.5, ["x"], _SpecLeg("S", 2.0), [_SpecLeg("T")]), _SpecOrder("B")])
        assert rows == [
            {
                "account": "A",
                "side": "SELL",
                "price": 1.5,
                "tags": ["x"],
                "leg": {"symbol": "S", "quantity": 2.0},
                "legs": [{"symbol": "T", "quantity": 0.0}],
            },
            {"account": "B", "side": "BUY", "price": None, "tags": [], "leg": None, "legs": []},
        ]

    def test_stringify_lists(self):
        encoder = PerspectiveTransforms.stringify_lists().encoder(_SpecOrder, {"legs"})
        assert _rows(encoder, [_SpecOrder("A", tags=["x", "y"])])[0]["tags"] == "[x,y]"


class _RowChannels(GatewayChannels):
    data_orders: ts[_DataOrder] = None
    csp_orders: Annotated[ts[_CspOrder], PerspectiveTransforms.stringify_lists()] = None
    spec_orders: ts[list[_SpecOrder]] = None
    models: ts[_Inner] = None


def _wait_for(condition, timeout=10.0):
    deadline = time.monotonic() + timeout
    while not condition():
        assert time.monotonic() < deadline, "timed out"
        time.sleep(0.05)


class _TickingChannels(GatewayChannels):
    data_orders: ts[_DataOrder] = None
    csp_orders: Annotated[ts[list[_CspOrder]], PerspectiveTransforms.stringify_lists()] = None
    spec_basket: Annotated[dict[str, ts[_SpecOrder]], PerspectiveTransforms.columns(n_tags=Column(int, lambda order: len(order.tags)))] = None

    def dynamic_keys(self):
        return {_TickingChannels.spec_basket: ["a", "b"]}


class _Ticks(GatewayModule):
    def connect(self, channels):
        channels.set_channel(_TickingChannels.data_orders, csp.const(_DataOrder("A", price=1.5)))
        channels.set_channel(_TickingChannels.csp_orders, csp.const([_CspOrder(account="B", tags=["x"]), _CspOrder(account="C")]))
        channels.set_channel(_TickingChannels.spec_basket, csp.const(_SpecOrder("D", tags=["y", "z"])), "a")
        channels.set_channel(_TickingChannels.spec_basket, csp.const(_SpecOrder("E")), "b")


class TestTicks:
    def test_records_of_each_row_type_tick_into_their_tables(self):
        module = MountPerspectiveTables(default_limit=10, update_interval=timedelta(milliseconds=50))
        gateway = Gateway(modules=[_Ticks(), module], channels=_TickingChannels())
        csp.run(gateway.graph, starttime=datetime.now(UTC), endtime=timedelta(milliseconds=500), realtime=True)
        tables = module._table_insts
        _wait_for(lambda: all(tables[name].size() for name in ("data_orders", "csp_orders", "spec_basket")))
        assert [row["account"] for row in tables["data_orders"].view().to_records()] == ["A"]
        assert [(row["account"], row["tags"]) for row in tables["csp_orders"].view().to_records()] == [("B", "[x]"), ("C", None)]
        # One row per tag, as `list_flatten` is cartesian by default.
        assert sorted((row["account"], row["tags"], row["n_tags"]) for row in tables["spec_basket"].view().to_records()) == [
            ("D", "y", 2),
            ("D", "z", 2),
            ("E", None, 0),
        ]


class TestModule:
    def test_the_module_shows_each_row_type(self):
        module = MountPerspectiveTables(
            tables={
                "data_orders": TableConfig(index="account", list_flatten="stringify"),
                "csp_orders": TableConfig(index="account", list_flatten="stringify"),
                "spec_orders": TableConfig(limit=10, list_flatten="stringify"),
                "models": TableConfig(limit=10),
            }
        )
        csp.run(Gateway(modules=[module], channels=_RowChannels()).graph, starttime=datetime(2023, 1, 1), endtime=timedelta(1))

        assert isinstance(module._encoders["models"], PspArrowEncoder)
        # The table's lists are text, so it has no `legs.symbol` to describe.
        described = {
            "price": {"description": "Limit price."},
            "live": {"description": "Whether it is working."},
            "leg.symbol": {"description": "The ticker."},
        }
        assert module._table_insts["data_orders"].metadata() == {"description": "An order, as a dataclass.", "columns": described}
        assert module._partial_tables == {"data_orders", "csp_orders"}
        batch = {
            "data_orders": [_DataOrder("A", price=1.5)],
            "csp_orders": [_CspOrder(account="B", tags=["x", "y"])],
            "spec_orders": [_SpecOrder("C", tags=["z"])],
        }
        apply_batch(batch, module._channel_groups, module._table_insts, module._partial_tables)
        records = {name: module._table_insts[name].view().to_records() for name in batch}
        assert (records["data_orders"][0]["account"], records["data_orders"][0]["price"]) == ("A", 1.5)
        assert (records["csp_orders"][0]["account"], records["csp_orders"][0]["tags"]) == ("B", "[x,y]")
        assert (records["spec_orders"][0]["account"], records["spec_orders"][0]["tags"]) == ("C", '["z"]')
