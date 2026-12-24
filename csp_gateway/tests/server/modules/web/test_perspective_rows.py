"""Tests of `csp_gateway.utils.struct.psp_rows`: Perspective rows of record types that are not pydantic models."""

import dataclasses
import time
from collections.abc import Mapping
from datetime import UTC, date, datetime, timedelta, timezone
from enum import Enum
from typing import Annotated, Any

import csp
import msgspec
import numpy as np
import pyarrow
import pytest
from csp import ts
from csp.typing import Numpy1DArray
from perspective import Server
from pydantic import Field, field_serializer, model_serializer

from csp_gateway import Column, Gateway, GatewayChannels, GatewayModule, GatewayStruct, MountPerspectiveTables, PerspectiveTransforms, TableConfig
from csp_gateway.server.modules.web.perspective import _encoder_for, apply_batch
from csp_gateway.utils.struct import psp as psp_module
from csp_gateway.utils.struct.psp import PspArrowEncoder, psp_schema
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

    def test_a_partial_batch_takes_the_first_record_there_is(self):
        encoder = _encoder_for(_CspOrder, None)
        assert encoder.encode([None, _CspOrder(account="A", price=2.0)], partial=True).column_names == ["account", "price"]

    def test_transforms_apply(self):
        encoder = PerspectiveTransforms.stringify_lists(separator="|", front="", end="").encoder(_CspOrder)
        assert _rows(encoder, [_CspOrder(account="A", tags=["x", "y"]), _CspOrder(account="B")])[0]["tags"] == "x|y"
        assert encoder.schema.field("legs").type == _encoder_for(_CspOrder, None).schema.field("legs").type
        summed = PerspectiveTransforms.columns(legs=Column(float, lambda order: sum(leg.quantity for leg in order.legs)), n=int).encoder(_CspOrder)
        assert summed.schema.names == ["account", "side", "price", "tags", "leg", "legs", "sizes", "n"]
        (row,) = _rows(summed, [_CspOrder(account="A", legs=[_CspLeg(quantity=1.0), _CspLeg(quantity=2.5)])])
        assert (row["legs"], row["n"]) == (3.5, None)


@dataclasses.dataclass
class _DataScalars:
    text: str = ""
    whole: int = 0
    number: float = 0.0
    flag: bool = False
    side: _Side = _Side.BUY
    when: datetime | None = None
    day: date | None = None
    leg: _DataLeg | None = None
    tags: list[str] = dataclasses.field(default_factory=list)


@dataclasses.dataclass(slots=True)
class _SlottedScalars:
    text: str = ""
    whole: int = 0
    number: float = 0.0
    flag: bool = False
    side: _Side = _Side.BUY
    when: datetime | None = None
    day: date | None = None


class _CspScalars(csp.Struct):
    text: str
    whole: int
    number: float
    flag: bool
    side: _Side
    when: datetime
    day: date


class _SpecScalars(msgspec.Struct):
    text: str = ""
    whole: int = 0
    number: float = 0.0
    flag: bool = False
    side: _Side = _Side.BUY
    when: datetime | None = None
    day: date | None = None


_SCALARS = {"text": "héllo", "whole": -(2**40), "number": 1.5, "flag": True, "side": _Side.SELL, "when": _WHEN, "day": date(2026, 11, 23)}
_NATIVE = {"text", "whole", "number", "flag", "side", "when", "day"}


@pytest.mark.skipif(psp_module._psp_native is None, reason="the csp_gateway.csp_gateway extension is not built")
class TestNativeRows:
    """The plain columns of each record type are read by `_psp_native`, and are what pyarrow builds."""

    @staticmethod
    def _encoders(row_type, monkeypatch, **kwargs):
        native = _encoder_for(row_type, None, **kwargs)
        with monkeypatch.context() as patch:
            patch.setattr(psp_module, "_psp_native", None)
            pure = _encoder_for(row_type, None, **kwargs)
        return native, pure

    @pytest.mark.parametrize("cls", [_DataScalars, _SlottedScalars, _CspScalars, _SpecScalars])
    def test_native_columns_match_pyarrow(self, cls, monkeypatch):
        native, pure = self._encoders(cls, monkeypatch)
        assert {column[0] for column in native._rows._native} == _NATIVE and pure._rows._native == ()
        assert f"7 of {len(native.schema)} native" in native.describe()
        records = [cls(**_SCALARS), cls(text="b"), None, cls(text="", number=float("nan"), when=_WHEN.replace(tzinfo=None))]
        assert native._rows._native_arrays(records, ()).keys() == _NATIVE
        table = native.encode(records)
        assert table.schema == pure.encode(records).schema
        assert str(table.to_pylist()) == str(pure.encode(records).to_pylist())
        assert table.to_pylist()[0]["side"] == "SELL" and table.to_pylist()[2]["text"] is None

    @pytest.mark.parametrize("cls", [_DataScalars, _SlottedScalars, _CspScalars, _SpecScalars])
    def test_an_offset_is_kept_where_pyarrow_is_told_to_ignore_it(self, cls, monkeypatch):
        native, pure = self._encoders(cls, monkeypatch)
        east = _WHEN.astimezone(timezone(timedelta(hours=5, minutes=30)))
        records = [cls(when=east), cls(when=_WHEN.replace(tzinfo=None))]
        expected = native.encode(records).to_pylist()
        monkeypatch.setenv("PYARROW_IGNORE_TIMEZONE", "1")
        assert pure.encode(records).to_pylist() == expected
        assert [row["when"] for row in expected] == [_WHEN, _WHEN]

    def test_a_field_a_csp_struct_leaves_unset_is_null(self, monkeypatch):
        native, pure = self._encoders(_CspScalars, monkeypatch)
        records = [_CspScalars(text="a"), _CspScalars(whole=2, side=_Side.BUY)]
        assert native._rows._native_arrays(records, ()).keys() == _NATIVE
        assert native.encode(records).to_pylist() == pure.encode(records).to_pylist()
        assert native.encode(records).to_pylist()[0] == {
            "text": "a",
            "whole": None,
            "number": None,
            "flag": None,
            "side": None,
            "when": None,
            "day": None,
        }
        assert native.encode(records[::-1], partial=True).column_names == ["whole", "side"]

    def test_a_whole_number_in_a_float_field(self, monkeypatch):
        native, pure = self._encoders(_DataScalars, monkeypatch)
        records = [_DataScalars(number=3), _DataScalars(number=2**53), _DataScalars(number=-7)]
        assert native._rows._native_arrays(records, ()).keys() == _NATIVE
        assert native.encode(records).column("number").to_pylist() == pure.encode(records).column("number").to_pylist() == [3.0, 2.0**53, -7.0]
        # One a float cannot hold exactly is left to pyarrow, as is a boolean.
        assert native._rows._native_arrays([_DataScalars(number=2**53 + 1)], ()) == {}
        assert native._rows._native_arrays([_DataScalars(number=True)], ()) == {}

    @pytest.mark.parametrize("values", [{"whole": "many"}, {"text": 5}, {"when": "now"}, {"side": "SELL"}, {"flag": 1}])
    def test_a_value_of_another_type_is_left_to_pyarrow(self, values, monkeypatch):
        native, pure = self._encoders(_DataScalars, monkeypatch)
        records = [_DataScalars(), _DataScalars(**values)]
        assert native._rows._native_arrays(records, ()) == {}

        def outcome(encoder):
            try:
                return encoder.encode(records).to_pylist()
            except TypeError as error:
                return str(error)

        assert outcome(native) == outcome(pure)

    def test_a_record_without_a_field_reads_as_python_reads_it(self, monkeypatch):
        native, pure = self._encoders(_DataScalars, monkeypatch)
        record = _DataScalars(text="a", whole=5)
        del record.whole
        del record.tags
        assert native._rows._native_arrays([record], ()).keys() == _NATIVE
        assert native.encode([record]).to_pylist() == pure.encode([record]).to_pylist()
        # The class's default shows through for one, and the other has no attribute at all.
        assert (native.encode([record]).column("whole").to_pylist(), native.encode([record]).column("tags").to_pylist()) == ([0], [None])

    def test_a_property_is_read_and_no_dict_is_made_for_the_record(self, monkeypatch):
        @dataclasses.dataclass
        class Priced:
            px: float = 0.0

        Priced.px = property(lambda self: self.__dict__["px"] * 100, lambda self, value: self.__dict__.__setitem__("px", value))
        native, pure = self._encoders(Priced, monkeypatch)
        assert native._rows._native_arrays([Priced(1.5)], ()).keys() == {"px"}
        assert native.encode([Priced(1.5)]).to_pylist() == pure.encode([Priced(1.5)]).to_pylist() == [{"px": 150.0}]

    @pytest.mark.parametrize("row_type", [dict, object, Mapping, dict[str, Any], Mapping[str, float]])
    def test_dict_records_are_read_by_item(self, row_type, monkeypatch):
        columns = PerspectiveTransforms.columns(x=float, y=str)
        native, pure = self._encoders(row_type, monkeypatch, transform=columns)

        class Keyed(dict):
            pass

        records = [{"x": 1.0, "y": "a"}, Keyed(x=2.0, y="b"), {}]
        expected = [{"x": 1.0, "y": "a"}, {"x": 2.0, "y": "b"}, {"x": None, "y": None}]
        assert native.encode(records).to_pylist() == pure.encode(records).to_pylist() == expected

    def test_an_encoder_keeps_the_reader_it_was_made_with(self, monkeypatch):
        encoder = _encoder_for(_DataScalars, None)
        monkeypatch.setattr(psp_module, "_psp_native", None)
        assert encoder._rows._native_arrays([_DataScalars(text="a")], ()).keys() == _NATIVE

    def test_an_attribute_that_raises_is_not_a_null(self):
        class Raises(msgspec.Struct):
            text: str = ""

        encoder = _encoder_for(Raises, None)
        record = Raises("a")

        class Broken:
            @property
            def text(self):
                raise RuntimeError("no text")

        with pytest.raises(RuntimeError, match="no text"):
            encoder.encode([Broken()])
        assert encoder.encode([record]).to_pylist() == [{"text": "a"}]

    def test_records_nested_in_records_and_lists(self, monkeypatch):
        native, pure = self._encoders(_DataOrder, monkeypatch)
        orders = [_DataOrder("A", leg=_DataLeg("S", 2.0), legs=[_DataLeg("T", 3.0), _DataLeg("U")]), _DataOrder("B")]
        assert native.encode(orders).to_pylist() == pure.encode(orders).to_pylist()
        # The records held are read natively too: a call for the orders, their legs, and the legs in their lists.
        calls = []
        extract = psp_module._psp_native.extract
        monkeypatch.setattr(psp_module._psp_native, "extract", lambda records, *rest: calls.append(len(records)) or extract(records, *rest))
        spied = _encoder_for(_DataOrder, None)
        assert spied.encode(orders).to_pylist() == pure.encode(orders).to_pylist()
        assert sorted(calls) == [2, 2, 2]

    def test_declared_columns_that_read_an_attribute(self, monkeypatch):
        class Book:
            def __init__(self, account, total):
                self.account, self.total = account, total

        columns = PerspectiveTransforms.columns(account=str, total=float, n=Column(int, lambda book: 1), legs=list[float])
        native, pure = self._encoders(Book, monkeypatch, transform=columns)
        assert {column[0] for column in native._rows._native} == {"account", "total"}
        books = [Book("A", 1.5), Book("B", 2), None]
        assert native._rows._native_arrays(books, ()).keys() == {"account", "total"}
        assert native.encode(books).to_pylist() == pure.encode(books).to_pylist()

    def test_a_large_batch_is_encoded_in_chunks(self, monkeypatch):
        monkeypatch.setattr(psp_module, "_ENCODE_CHUNK", 2)
        encoder = _encoder_for(_DataScalars, None)
        records = [_DataScalars(text=str(i), whole=i) for i in range(5)]
        calls = []
        extract = encoder._rows._extract
        monkeypatch.setattr(encoder._rows, "_extract", lambda batch, *rest: calls.append(len(batch)) or extract(batch, *rest))
        table = encoder.encode(records)
        assert calls == [2, 2, 1]
        assert {column.num_chunks for column in table.columns} == {3}
        assert table.column("whole").to_pylist() == [0, 1, 2, 3, 4]
        perspective_table = Server().new_local_client().table(encoder.empty_ipc(), list_flatten="stringify")
        perspective_table.update(encoder.encode_ipc(records))
        assert perspective_table.size() == 5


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


@dataclasses.dataclass
class _WholeLeg:
    symbol: str = ""
    quantity: int = 0


class _HoldsRecords(GatewayStruct):
    """A pydantic model that holds records that are not."""

    name: str = ""
    leg: _DataLeg | None = None
    legs: list[_DataLeg] = []
    fill: _CspLeg | None = None
    spec: _SpecLeg | None = None
    specs: list[_SpecLeg] = []


class _DumpedHolder(_HoldsRecords):
    """The same, read through `model_dump`."""

    @model_serializer(mode="wrap")
    def _as_is(self, handler):
        return handler(self)


class _Priced(GatewayStruct):
    price: float = 0.0
    side: _Side

    @field_serializer("price")
    def _cents(self, value):
        return round(value * 100)


@dataclasses.dataclass
class _HoldsModel:
    name: str = ""
    priced: _Priced | None = None
    dumped: _DumpedHolder | None = None


@dataclasses.dataclass
class _HoldsModels:
    models: list[_DumpedHolder | None] = dataclasses.field(default_factory=list)


@dataclasses.dataclass
class _Parent:
    child: "_Child | None" = None


class _Child(GatewayStruct):
    parent: _Parent | None = None
    n: int = 0


def _held():
    return {
        "name": "a",
        "leg": _DataLeg("S", 2.0),
        "legs": [_DataLeg("T", 3.0), _DataLeg("U")],
        "fill": _CspLeg(symbol="F"),
        "spec": _SpecLeg("M", 1.5),
        "specs": [_SpecLeg("N")],
    }


_HELD_ROW = {
    "name": "a",
    "leg": {"symbol": "S", "quantity": 2.0},
    "legs": [{"symbol": "T", "quantity": 3.0}, {"symbol": "U", "quantity": 0.0}],
    "fill": {"symbol": "F", "quantity": None},
    "spec": {"symbol": "M", "quantity": 1.5},
    "specs": [{"symbol": "N", "quantity": 0.0}],
}
_EMPTY_ROW = {"name": "b", "leg": None, "legs": [], "fill": None, "spec": None, "specs": []}


class TestOneReaderForEachType:
    """A record is read by the reader of its own type, whatever holds it."""

    @pytest.mark.parametrize("cls", [_HoldsRecords, _DumpedHolder])
    def test_a_model_holds_records_of_other_types(self, cls):
        encoder = PspArrowEncoder(cls, {"id", "timestamp"})
        assert (encoder._attributes is None) is (cls is _DumpedHolder)
        leg = pyarrow.struct([("symbol", pyarrow.string()), ("quantity", pyarrow.float64())])
        assert [field.type for field in encoder.schema][1:] == [leg, pyarrow.list_(leg), leg, leg, pyarrow.list_(leg)]
        records = [cls(**_held()), cls(name="b")]
        assert encoder.encode(records).to_pylist() == [_HELD_ROW, _EMPTY_ROW]
        assert encoder._encode_dumped(records).to_pylist() == [_HELD_ROW, _EMPTY_ROW]
        assert psp_schema(cls, {"id", "timestamp"}) == {
            "name": str,
            **{
                f"{field}.{column}": kind
                for field in ("leg", "legs", "fill", "spec", "specs")
                for column, kind in (("symbol", str), ("quantity", float))
            },
        }

    def test_a_table_of_a_model_that_holds_records(self):
        encoder = PspArrowEncoder(_HoldsRecords, {"legs", "specs"})
        table = Server().new_local_client().table(encoder.empty_ipc(), index="id", metadata=encoder.metadata())
        table.update(encoder.encode_ipc([_HoldsRecords(id="x", **_held())]))
        (row,) = table.view().to_records()
        assert (row["leg.symbol"], row["fill.symbol"], row["spec.quantity"]) == ("S", "F", 1.5)
        # A held record's fields are described under their dotted names, as a held model's are.
        assert table.metadata()["columns"] == {"leg.symbol": {"description": "The ticker."}, "spec.symbol": {"description": "The ticker."}}

    def test_exclusions_inside_a_held_record(self):
        encoder = PspArrowEncoder(_HoldsRecords, {"id": True, "timestamp": True, "leg": {"quantity"}, "legs": True, "specs": {"symbol": True}})
        assert encoder.schema.names == ["name", "leg", "fill", "spec", "specs"]
        assert encoder.schema.field("leg").type == pyarrow.struct([("symbol", pyarrow.string())])
        assert encoder.schema.field("specs").type == pyarrow.list_(pyarrow.struct([("quantity", pyarrow.float64())]))

    def test_a_partial_batch_leaves_out_an_unset_field_that_holds_records(self):
        class Sparse(GatewayStruct):
            name: str
            leg: _DataLeg
            legs: list[_SpecLeg]

        encoder = PspArrowEncoder(Sparse, {"timestamp"})
        records = [Sparse(id="a", name="a"), Sparse(id="b", leg=_DataLeg("S"), legs=[_SpecLeg("N")])]
        partial = encoder.encode(records, partial=True)
        assert partial.column_names == ["id", "name"]
        assert encoder._encode_dumped(records, partial=True).column_names == partial.column_names
        full = encoder.encode(records).to_pylist()
        assert (full[0]["leg"], full[0]["legs"]) == (None, None) and full[1]["legs"] == [{"symbol": "N", "quantity": 0.0}]
        assert encoder._encode_dumped(records).to_pylist() == full

    @pytest.mark.parametrize("holder", [_HoldsRecords, _DumpedHolder])
    def test_records_held_by_a_model_held_by_a_model(self, holder):
        class Outer(GatewayStruct):
            held: holder | None = None
            many: list[holder] = []

        encoder = PspArrowEncoder(Outer, {"id": True, "timestamp": True, "held": {"id", "timestamp"}, "many": {"id", "timestamp"}})
        records = [Outer(held=holder(**_held()), many=[holder(name="b")]), Outer()]
        expected = [{"held": _HELD_ROW, "many": [_EMPTY_ROW]}, {"held": None, "many": []}]
        assert encoder.encode(records).to_pylist() == expected
        assert encoder._encode_dumped(records).to_pylist() == expected

    def test_a_model_held_by_a_dataclass_is_read_as_a_model(self):
        encoder = _encoder_for(_HoldsModel, {"priced": {"id", "timestamp"}, "dumped": {"id", "timestamp", "legs", "fill", "spec", "specs"}})
        records = [
            _HoldsModel("a", _Priced(price=1.5, side=_Side.SELL), _DumpedHolder(name="d", leg=_DataLeg("S", 2.0))),
            _HoldsModel("b", _Priced(price=2.0)),
            _HoldsModel("c"),
        ]
        rows = encoder.encode(records).to_pylist()
        # Its serializer applies, and the field it leaves unset is null.
        assert rows[0]["priced"] == {"price": 150.0, "side": "SELL"} and rows[1]["priced"] == {"price": 200.0, "side": None}
        assert rows[0]["dumped"] == {"name": "d", "leg": {"symbol": "S", "quantity": 2.0}}
        assert (rows[1]["dumped"], rows[2]["priced"]) == (None, None)

    def test_types_that_hold_each_other(self, caplog):
        with caplog.at_level("WARNING"):
            of_model = PspArrowEncoder(_Child, {"id", "timestamp"})
            of_dataclass = _encoder_for(_Parent, {"child": {"id", "timestamp"}})
        # A record with no column of its own is no column: a struct of no fields would show nothing, and a list of them a row each.
        assert of_model.schema.names == ["n"]
        assert of_dataclass.schema.field("child").type == pyarrow.struct([("n", pyarrow.int64())])
        assert "_Parent.child" in caplog.text and "_Child.parent" in caplog.text
        assert of_model.encode([_Child(n=1, parent=_Parent(_Child(n=2)))]).to_pylist() == [{"n": 1}]
        assert of_dataclass.encode([_Parent(_Child(n=2, parent=_Parent()))]).to_pylist() == [{"child": {"n": 2}}]

    def test_a_held_type_whose_annotations_cannot_be_resolved_is_left_out(self, caplog):
        @dataclasses.dataclass
        class Dangling:
            other: "NotDefinedAnywhere" = None  # noqa: F821

        class Holder(GatewayStruct):
            name: str = ""
            dangling: Dangling | None = None

        with caplog.at_level("WARNING"):
            encoder = PspArrowEncoder(Holder, {"id", "timestamp"})
        assert encoder.schema.names == ["name"] and "Holder.dangling" in caplog.text
        assert psp_schema(Holder, {"id", "timestamp"}) == {"name": str}

    @pytest.mark.parametrize("cls", [_HoldsRecords, _DumpedHolder])
    def test_a_held_record_of_other_values_than_its_fields_is_null(self, cls, caplog):
        encoder = PspArrowEncoder(cls, {"id", "timestamp", "fill", "spec", "specs"})
        records = [cls(name="a", leg=_DataLeg(5, "many")), cls(name="b", leg=_DataLeg("S", 1.0))]
        with caplog.at_level("WARNING"):
            first = encoder.encode(records).to_pylist()
            encoder.encode(records)
        # The batch is kept, with the column null for it, and said once.
        assert [(row["name"], row["leg"]) for row in first] == [("a", None), ("b", None)]
        assert caplog.text.count(f"Perspective shows {cls.__name__}.leg as null") == 1
        assert encoder.encode(records[1:]).to_pylist()[0]["leg"] == {"symbol": "S", "quantity": 1.0}

    @pytest.mark.parametrize("whole", [_WholeLeg("S", 2**70), _WholeLeg("\ud800", 1)])
    def test_a_held_record_of_a_value_arrow_cannot_take_is_null(self, whole):
        class Sized(GatewayStruct):
            name: str = ""
            leg: _WholeLeg | None = None
            legs: list[_WholeLeg] = []

        encoder = PspArrowEncoder(Sized, {"id", "timestamp"})
        rows = encoder.encode([Sized(name="a", leg=whole, legs=[whole, whole]), Sized(name="b")]).to_pylist()
        # A list keeps its length, with a null for each record in it.
        assert rows == [{"name": "a", "leg": None, "legs": [None, None]}, {"name": "b", "leg": None, "legs": []}]

    def test_an_excluded_field_that_holds_a_record_is_null_on_both_paths(self):
        class Hidden(GatewayStruct):
            name: str = ""
            leg: _DataLeg | None = Field(None, exclude=True)

        encoder = PspArrowEncoder(Hidden, {"id", "timestamp"})
        records = [Hidden(name="a", leg=_DataLeg("S"))]
        assert encoder._attributes is None
        assert encoder.encode(records).to_pylist() == encoder._encode_dumped(records).to_pylist() == [{"name": "a", "leg": None}]

    def test_models_on_the_model_dump_path_held_in_a_list(self):
        encoder = _encoder_for(_HoldsModels, None)
        held = [_DumpedHolder(name="a", leg=_DataLeg("S")), None, _DumpedHolder(name="b"), _DumpedHolder(name="c", legs=[_DataLeg("T")])]
        (row,) = encoder.encode([_HoldsModels(held)]).to_pylist()
        assert [None if model is None else (model["name"], model["leg"], model["legs"]) for model in row["models"]] == [
            ("a", {"symbol": "S", "quantity": 0.0}, []),
            None,
            ("b", None, []),
            ("c", None, [{"symbol": "T", "quantity": 0.0}]),
        ]

    def test_a_value_that_is_no_model_where_a_model_is_held(self):
        with pytest.raises(TypeError, match="Column 'priced' of _HoldsModel does not hold its declared type"):
            _encoder_for(_HoldsModel, None).encode([_HoldsModel("a", priced={"price": 1.0})])

    @pytest.mark.skipif(psp_module._psp_native is None, reason="the csp_gateway.csp_gateway extension is not built")
    def test_held_records_are_read_natively(self, monkeypatch):
        calls = []
        extract = psp_module._psp_native.extract
        monkeypatch.setattr(psp_module._psp_native, "extract", lambda records, *rest: calls.append(len(records)) or extract(records, *rest))
        encoder = PspArrowEncoder(_HoldsRecords, {"id", "timestamp"})
        assert encoder.encode([_HoldsRecords(**_held()), _HoldsRecords(name="b")]).to_pylist() == [_HELD_ROW, _EMPTY_ROW]
        # The models, then each field of records, and the records in each list.
        assert sorted(calls) == [1, 2, 2, 2, 2, 2]
        # What it reads is what is shown: a reader that gives other values is seen in the table.
        monkeypatch.setattr(psp_module._psp_native, "extract", lambda records, columns, *rest: extract([None] * len(records), columns, *rest))
        nulled = PspArrowEncoder(_HoldsRecords, {"id", "timestamp"}).encode([_HoldsRecords(**_held())]).to_pylist()[0]
        assert nulled["leg"] == {"symbol": None, "quantity": None}
