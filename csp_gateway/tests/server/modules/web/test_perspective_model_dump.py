"""Tests of `csp_gateway.utils.struct.psp_model_dump`: the columns read through pydantic's `model_dump`, and what decides that."""

import dataclasses
from datetime import UTC, date, datetime
from enum import Enum
from unittest.mock import patch

import csp
import numpy as np
import pytest
from csp.typing import Numpy1DArray
from perspective import Server
from pydantic import BaseModel, Field, field_serializer, model_serializer
from pydantic_core import core_schema

from csp_gateway import GatewayStruct
from csp_gateway.tests.server.modules.web.test_perspective import (
    MyTestEnum,
    MyTestStruct,
    MyTestSubStruct,
    _Color,
    _JsonLeaf,
    _JsonSerialized,
    _Leaf,
    _ModelSerialized,
    _RawSummarized,
    _Serialized,
    _two_parts,
    _Wide,
    _wide_records,
)
from csp_gateway.utils.struct import psp as psp_module, psp_model_dump as model_dump_module
from csp_gateway.utils.struct.psp import PspArrowEncoder


class _HoldsSerialized(GatewayStruct):
    inner: _Serialized


class _RawSerialized(_RawSummarized):
    """A python serializer on another field, and the whole struct type on the `model_dump` path."""

    @field_serializer("x")
    def _double(self, value: int) -> int:
        return value * 2

    def _implicitly_unset(self):
        return super()._implicitly_unset()


class _HoldsRawSerialized(GatewayStruct):
    inner: _RawSerialized
    many: list[_RawSerialized] = []


class _HoldsJsonLeaf(GatewayStruct):
    leaf: _JsonLeaf


class _JsonModel(GatewayStruct):
    x: int
    y: int = 1
    leaf: _JsonLeaf | None = None

    @model_serializer(mode="wrap", when_used="json")
    def _double(self, handler):
        return {name: value * 2 if isinstance(value, int) else value for name, value in handler(self).items()}


class _Hidden(GatewayStruct):
    x: int = 0
    secret: int = Field(0, exclude=True)


class _AlwaysSet(GatewayStruct):
    x: int = 0

    def _implicitly_unset(self):
        return set()


class _Lowered(GatewayStruct):
    side: _Color = _Color.RED

    @field_serializer("side")
    def _side(self, value):
        return value.name.lower()


class _Bracketed(GatewayStruct):
    label: str | _Color = "x"

    @field_serializer("label")
    def _label(self, value):
        return f"<{value}>"


class _Scaled(GatewayStruct):
    arr: Numpy1DArray[float] = np.array([1.0, 2.0])

    @field_serializer("arr")
    def _arr(self, value):
        return [item * 10 for item in value.tolist()]


class _TwiceSerialized(GatewayStruct):
    a: int = 0
    b: float = 0.0
    c: str = ""

    @field_serializer("a", "b")
    def _double(self, value):
        return value * 2


class _ThriceSerialized(_TwiceSerialized):
    @field_serializer("a", "b")
    def _double(self, value):
        return value * 3


class _SafeSerialized(GatewayStruct):
    """A serializer on a field with no default, which a record can leave unset."""

    x: int

    @field_serializer("x")
    def _double(self, value):
        return None if value is None else value * 2


class _HoldsSafeSerialized(GatewayStruct):
    inner: _SafeSerialized | None = None
    many: list[_SafeSerialized] = []


@dataclasses.dataclass
class _Point:
    x: int
    tags: set


class _Blobs(GatewayStruct):
    blob: dict = {}
    blobs: list[dict] = []
    typed: dict[str, _Leaf] = {}


class TestAttributesMatchModelDump:
    @staticmethod
    def _both(struct_type, records, excluded=None):
        encoder = struct_type.psp_arrow_encoder(excluded)
        return encoder, encoder.encode(records).to_pylist(), encoder._encode_dumped(records).to_pylist()

    def test_every_column_kind_matches_model_dump(self):
        encoder, fast, dumped = self._both(_Wide, _wide_records())
        assert encoder._attributes is not None
        assert fast == dumped

    def test_exclusions_match_model_dump(self):
        encoder, fast, dumped = self._both(_Wide, _wide_records(), {"leaf": {"n"}, "blob": True, "arr": True})
        assert encoder._attributes is not None
        assert fast == dumped
        assert "blob" not in encoder.schema.names

    def test_existing_test_structs_match_model_dump(self):
        now = datetime.now(UTC)
        records = [
            MyTestStruct(sub=MyTestSubStruct(y=[1, 2], z=1.0, timestamp=now), z=MyTestEnum.b, timestamp=now),
            MyTestStruct(sub=MyTestSubStruct(y=[], z=2.0), timestamp=now),
            MyTestStruct(timestamp=now),
        ]
        encoder, fast, dumped = self._both(MyTestStruct, records)
        assert encoder._attributes is not None
        assert fast == dumped

    def test_csp_enum_arrays_match_model_dump(self):
        class Status(csp.Enum):
            READY = 1
            DONE = 2

        class WithStatuses(GatewayStruct):
            statuses: Numpy1DArray[Status]
            values: Numpy1DArray[float]

        records = [WithStatuses(statuses=np.array([Status.READY, Status.DONE], dtype=object), values=np.array([1.0, 2.0])), WithStatuses()]
        _, fast, dumped = self._both(WithStatuses, records)
        assert fast == dumped

    @pytest.mark.parametrize("cls", [_Serialized, _HoldsSerialized])
    def test_a_python_serializer_is_read_through_model_dump_for_its_column_only(self, cls):
        records = [_Serialized(x=2), _Serialized(x=3)] if cls is _Serialized else [_HoldsSerialized(inner=_Serialized(x=2)), _HoldsSerialized()]
        encoder, fast, dumped = self._both(cls, records)
        assert encoder._attributes is not None
        assert fast == dumped
        assert (fast[0]["x"] if cls is _Serialized else fast[0]["inner"]["x"]) == 4

    def test_perspective_tables_match(self):
        encoder = _Wide.psp_arrow_encoder()
        client = Server().new_local_client()
        options = {"list_flatten": "cartesian", "map_flatten": "stringify_formatted"}
        records = _wide_records()
        fast = client.table(encoder.empty_ipc(), **options)
        fast.update(encoder.encode_ipc(records))
        dumped = client.table(encoder.empty_ipc(), **options)
        dumped.update(encoder._encode_dumped(records))
        assert fast.view().to_columns() == dumped.view().to_columns()


class TestModelDumpFallback:
    @pytest.mark.parametrize(("record", "shown"), [(_Lowered(), {"side": "red"}), (_Bracketed(), {"label": "<x>"})])
    def test_a_python_serializer_on_an_enum_or_text_union_field_uses_model_dump(self, record, shown):
        encoder = type(record).psp_arrow_encoder({"id", "timestamp"})
        assert encoder._attributes is None
        assert encoder.encode([record]).to_pylist() == [shown]

    def test_raw_override_on_the_model_dump_path(self):
        encoder = _RawSerialized.psp_arrow_encoder()
        assert encoder._attributes is None
        row = encoder.encode([_RawSerialized(x=2, parts=_two_parts())]).to_pylist()[0]
        assert (row["x"], row["parts"]) == (4, "a RED 1 | b BLUE 2.5")

        encoder = _HoldsRawSerialized.psp_arrow_encoder()
        assert encoder._attributes is None
        record = _HoldsRawSerialized(
            inner=_RawSerialized(x=1, parts=_two_parts()), many=[_RawSerialized(x=5, parts=_two_parts()[1:]), _RawSerialized()]
        )
        row = encoder.encode([record]).to_pylist()[0]
        assert (row["inner"]["x"], row["inner"]["parts"]) == (2, "a RED 1 | b BLUE 2.5")
        assert [(inner["x"], inner["parts"]) for inner in row["many"]] == [(10, "b BLUE 2.5"), (0, None)]

    @pytest.mark.parametrize(
        "record,expected",
        [
            (_Hidden(x=1, secret=2), {"x": 1, "secret": None}),
            (_ModelSerialized(x=1), {"x": 2}),
            (_AlwaysSet(x=1), {"x": 1}),
        ],
    )
    def test_struct_types_attributes_cannot_stand_in_for_use_model_dump(self, record, expected):
        encoder = type(record).psp_arrow_encoder()
        assert encoder._attributes is None
        row = encoder.encode([record]).to_pylist()[0]
        assert {key: row[key] for key in expected} == expected

    def test_shared_definitions_are_checked_for_serializers(self):
        class Doubled(BaseModel):
            n: int = 0

            @field_serializer("n")
            def _double(self, value: int) -> int:
                return value * 2

        class Pair(BaseModel):
            a: Doubled = Doubled()
            b: Doubled = Doubled()

        encoder = PspArrowEncoder(Pair)
        assert encoder._attributes is not None
        assert encoder.encode([Pair(a=Doubled(n=1))]).to_pylist() == [{"a": {"n": 2}, "b": {"n": 0}}]

    def test_core_schema_walk(self):
        python_serializer = {"type": "function-plain", "function": str}
        json_serializer = {"type": "function-plain", "function": str, "when_used": "json"}
        definitions = {
            "leaf": {"type": "int", "serialization": python_serializer},
            "loop": {"type": "list", "items_schema": {"type": "definition-ref", "schema_ref": "loop"}},
        }
        runs = model_dump_module._runs_python_serializer
        assert runs({"type": "int", "serialization": python_serializer}, {})
        assert not runs({"type": "int", "serialization": json_serializer}, {})
        assert runs({"type": "union", "choices": [{"type": "str"}, {"type": "int", "serialization": python_serializer}]}, {})
        assert runs({"type": "nullable", "schema": {"type": "definition-ref", "schema_ref": "leaf"}}, definitions)
        assert not runs({"type": "definition-ref", "schema_ref": "loop"}, definitions)
        assert not runs({"type": "definition-ref", "schema_ref": "missing"}, definitions)
        assert runs({"choices": [{"type": "int", "serialization": python_serializer}]}, {})
        assert not runs({"type": "model", "schema": {"type": "int", "serialization": python_serializer}}, {})
        assert model_dump_module._resolve({"type": "definition-ref", "schema_ref": "leaf"}, definitions) is definitions["leaf"]

    @pytest.mark.parametrize(
        "core_schema",
        [
            None,
            {"type": "int"},
            {"type": "model", "schema": {"type": "dataclass-fields", "fields": {}}},
        ],
    )
    def test_unfamiliar_core_schemas_use_model_dump(self, core_schema):
        cls = type("NotAStruct", (), {} if core_schema is None else {"__pydantic_core_schema__": core_schema})
        assert model_dump_module._attribute_reads(psp_module._ArrowSpec(cls, [], [], {}, {})) is None


class TestJsonOnlySerializers:
    def test_columns_show_what_the_serializer_returns(self):
        own = {"id", "timestamp"}
        encoder = _JsonSerialized.psp_arrow_encoder({"id": True, "timestamp": True, "leaf": own, "leaves": own})
        record = _JsonSerialized(
            price=1.5,
            when=datetime(2024, 1, 2, 3, 4, 5),
            day=date(2024, 1, 2),
            scaled=[1.0, 2.0],
            leaf=_JsonLeaf(n=1.0),
            leaves=[_JsonLeaf(n=2.0), _JsonLeaf()],
        )
        assert encoder.encode([record]).to_pylist() == [
            {
                "price": 150.0,
                "when": datetime(2024, 1, 2, 3, 4, 5, tzinfo=UTC),
                "day": date(2024, 1, 2),
                "scaled": [2.0, 4.0],
                "leaf": {"n": 100.0},
                "leaves": [{"n": 200.0}, {"n": None}],
            }
        ]

    def test_the_table_shows_what_the_serializer_returns(self):
        encoder = _JsonSerialized.psp_arrow_encoder({"scaled", "leaves"})
        table = Server().new_local_client().table(encoder.empty_ipc(), index="id")
        table.update(encoder.encode_ipc([_JsonSerialized(id="a", price=1.5, when=datetime(2024, 1, 2), day=date(2024, 1, 2), leaf=_JsonLeaf(n=1.0))]))
        (row,) = table.view().to_records()
        assert (row["price"], row["leaf.n"]) == (150.0, 100.0)

    def test_a_serializer_is_not_run_on_a_field_left_unset(self):
        encoder = _JsonSerialized.psp_arrow_encoder({"timestamp", "scaled", "leaves"})
        (row,) = encoder.encode([_JsonSerialized.model_validate({"id": "a", "leaf": {}})]).to_pylist()
        assert (row["price"], row["when"], row["leaf"]["n"]) == (None, None, None)
        partial = encoder.encode([_JsonSerialized.model_validate({"id": "a", "price": 1.0})], partial=True)
        assert partial.to_pylist() == [{"id": "a", "price": 100.0, "leaf": None}]

    def test_a_json_only_model_serializer_applies_to_every_column(self):
        encoder = _JsonModel.psp_arrow_encoder({"id", "timestamp"})
        (row,) = encoder.encode([_JsonModel(x=2, leaf=_JsonLeaf(id="a", n=1.0))]).to_pylist()
        assert (row["x"], row["y"]) == (4, 2)
        assert (row["leaf"]["id"], row["leaf"]["n"]) == ("a", 100.0)
        assert isinstance(row["leaf"]["timestamp"], datetime)

    def test_a_field_serializer_is_read_through_model_dump_for_its_column_only(self):
        records = [
            _JsonSerialized(
                price=1.5, when=datetime(2024, 1, 2, 3, 4, 5), day=date(2024, 1, 2), scaled=[1.0], leaf=_JsonLeaf(n=1.0), leaves=[_JsonLeaf()]
            ),
            _JsonSerialized(),
        ]
        for cls, items in (
            (_JsonSerialized, records),
            (_JsonLeaf, [_JsonLeaf(n=2.0), _JsonLeaf()]),
            (_HoldsJsonLeaf, [_HoldsJsonLeaf(leaf=_JsonLeaf(n=3.0))]),
        ):
            encoder = cls.psp_arrow_encoder()
            assert encoder._attributes is not None
            assert encoder.encode(items).to_pylist() == encoder._encode_dumped(items).to_pylist()

    def test_a_model_serializer_is_read_through_model_dump(self):
        assert _JsonModel.psp_arrow_encoder()._attributes is None

    def test_the_serializers_of_timestamps_and_csp_enums_are_not_counted(self):
        spec = psp_module._arrow_spec(_Wide, None)
        assert {"timestamp", "csp_color"} <= {field.name for field in spec.fields}
        assert spec.json == frozenset()
        assert model_dump_module._json_serialized(object, []) == frozenset()

    @staticmethod
    def _enum_with(serializer):
        class Side(Enum):
            BUY = 1
            SELL = 2

            @classmethod
            def __get_pydantic_core_schema__(cls, source_type, handler):
                return core_schema.no_info_after_validator_function(cls, core_schema.any_schema(), serialization=serializer)

        return Side

    @staticmethod
    def _struct_of(enum_type):
        class Sided(GatewayStruct):
            side: enum_type
            sides: list[enum_type] = []

        return Sided

    def test_an_enum_type_whose_own_serializer_gives_names_is_read_from_attributes(self):
        from ccflow.enums import Enum as CcflowEnum

        class CcflowSide(CcflowEnum):
            BUY = 1
            SELL = 2

        named = core_schema.plain_serializer_function_ser_schema(lambda member: member.name, when_used="json")
        for side in (CcflowSide, self._enum_with(named)):
            cls = self._struct_of(side)
            encoder = cls.psp_arrow_encoder({"id", "timestamp"})
            assert encoder._attributes is not None
            records = [cls(side=side.BUY, sides=[side.SELL, side.BUY])]
            assert encoder.encode(records).to_pylist() == encoder._encode_dumped(records).to_pylist() == [{"side": "BUY", "sides": ["SELL", "BUY"]}]

    @pytest.mark.parametrize(
        ("serializer", "shown"),
        [
            (core_schema.plain_serializer_function_ser_schema(lambda member: member.name.lower(), when_used="json"), "buy"),
            (core_schema.plain_serializer_function_ser_schema(lambda member, info: member.name, info_arg=True, when_used="json"), "BUY"),
            (core_schema.wrap_serializer_function_ser_schema(lambda member, handler: member.name, when_used="json"), "BUY"),
            (
                core_schema.plain_serializer_function_ser_schema(
                    lambda member: member.name if member.value == 1 else member.missing, when_used="json"
                ),
                "BUY",
            ),
        ],
    )
    def test_an_enum_types_other_serializers_are_still_run(self, serializer, shown):
        side = self._enum_with(serializer)
        cls = self._struct_of(side)
        encoder = cls.psp_arrow_encoder({"id", "timestamp", "sides"})
        assert encoder._attributes is None
        assert encoder.encode([cls(side=side.BUY)]).to_pylist() == [{"side": shown}]


class TestSerializedColumns:
    """Columns with a serializer are dumped for the whole batch in one call, and match `model_dump`."""

    def test_a_batch_is_dumped_without_a_model_dump_per_record(self):
        encoder = _TwiceSerialized.psp_arrow_encoder()
        assert set(encoder._attributes._dumped) == {"a", "b"}
        records = [_TwiceSerialized(a=1, b=1.5, c="x"), _TwiceSerialized(a=2, b=2.5, c="y")]
        expected = encoder._encode_dumped(records).to_pylist()
        with patch.object(_TwiceSerialized, "model_dump", side_effect=AssertionError("model_dump")):
            rows = encoder.encode(records).to_pylist()
        assert [(row["a"], row["b"], row["c"]) for row in rows] == [(2, 3.0, "x"), (4, 5.0, "y")]
        assert rows == expected

    def test_a_batch_longer_than_one_call_takes(self, monkeypatch):
        monkeypatch.setattr(model_dump_module, "_SERIALIZE_CHUNK", 2)
        encoder = _TwiceSerialized.psp_arrow_encoder()
        records = [_TwiceSerialized(a=i, b=i / 2, c=str(i)) for i in range(5)]
        assert encoder.encode(records).to_pylist() == encoder._encode_dumped(records).to_pylist()

    def test_records_of_a_subclass_are_dumped_with_their_own_serializers(self):
        encoder = _TwiceSerialized.psp_arrow_encoder()
        records = [_TwiceSerialized(a=1, b=1.5, c="x"), _ThriceSerialized(a=2, b=2.5, c="y")]
        with patch.object(_TwiceSerialized, "model_dump", autospec=True, side_effect=_TwiceSerialized.model_dump) as model_dump:
            rows = encoder.encode(records).to_pylist()
        # One dump per record for the two columns together.
        assert model_dump.call_count == len(records)
        assert [(row["a"], row["b"]) for row in rows] == [(2, 3.0), (6, 7.5)]
        assert rows == encoder._encode_dumped(records).to_pylist()

    def test_unset_fields_and_missing_structs_are_null(self):
        dropped = _SafeSerialized(x=3)
        dropped.__pydantic_fields_set__.discard("x")
        leaves = [_SafeSerialized(x=1), _SafeSerialized(), dropped]
        encoder = _SafeSerialized.psp_arrow_encoder()
        assert encoder._attributes is not None
        assert [row["x"] for row in encoder.encode(leaves).to_pylist()] == [2, None, None]
        assert encoder.encode(leaves).to_pylist() == encoder._encode_dumped(leaves).to_pylist()

        holders = [_HoldsSafeSerialized(inner=leaves[0], many=leaves), _HoldsSafeSerialized(), _HoldsSafeSerialized(inner=None, many=[])]
        encoder = _HoldsSafeSerialized.psp_arrow_encoder()
        assert encoder._attributes is not None
        assert encoder.encode(holders).to_pylist() == encoder._encode_dumped(holders).to_pylist()

    def test_an_array_with_a_serializer_is_dumped_for_its_column_only(self):
        encoder = _Scaled.psp_arrow_encoder({"id", "timestamp"})
        assert set(encoder._attributes._dumped) == {"arr"}
        records = [_Scaled(), _Scaled(arr=np.array([]))]
        assert encoder.encode(records).to_pylist() == encoder._encode_dumped(records).to_pylist() == [{"arr": [10.0, 20.0]}, {"arr": []}]

    def test_a_schema_of_another_shape_is_dumped_per_record(self):
        assert model_dump_module._rows_serializer(type("NotAStruct", (), {"__pydantic_core_schema__": {"type": "int"}})) is None
        assert model_dump_module._rows_serializer(_ModelSerialized) is None


class TestDictColumns:
    """A dict is written as JSON text from the attribute, unless it holds something `model_dump` would change."""

    def test_plain_dicts_are_written_without_model_dump(self):
        encoder = _Blobs.psp_arrow_encoder()
        assert set(encoder._attributes._raw_dicts) == {"blob", "blobs"}
        assert set(encoder._attributes._dumped) == {"typed"}
        now = datetime(2026, 11, 16, 12, 0, 0)
        records = [
            _Blobs(blob={"a": [1, {"when": now}], 2: (1, 2), "color": _Color.RED, "raw": b"x", "none": None}, blobs=[{"a": 1}, {}]),
            _Blobs(blob={}, blobs=[]),
            _Blobs(),
        ]
        expected = encoder._encode_dumped(records).to_pylist()
        with patch.object(_Blobs, "model_dump", side_effect=AssertionError("model_dump")):
            # `typed` is still dumped, so leave it out to show the other two are not.
            fast = _Blobs.psp_arrow_encoder({"typed"}).encode(records).to_pylist()
        assert fast == [{key: value for key, value in row.items() if key != "typed"} for row in expected]
        assert encoder.encode(records).to_pylist() == expected

    @pytest.mark.parametrize(
        "value",
        [
            {"leaf": _Leaf(n=1, when=datetime(2026, 11, 16))},
            {"deep": [{"leaf": _Leaf(n=2, when=datetime(2026, 11, 16))}]},
            {"point": _Point(x=1, tags={1})},
            {"ints": {1, 2, 3}},
            {"big": 2**70},
        ],
    )
    def test_dicts_model_dump_would_change_are_read_through_it(self, value):
        encoder = _Blobs.psp_arrow_encoder({"typed"})
        records = [_Blobs(blob=value, blobs=[value, {"plain": 1}]), _Blobs(blob={"plain": 1})]

        def outcome(encode):
            try:
                return encode(records).to_pylist()
            except Exception as error:  # noqa: BLE001 -- whatever the `model_dump` path raises, this one does
                return type(error)

        assert outcome(encoder.encode) == outcome(encoder._encode_dumped)
