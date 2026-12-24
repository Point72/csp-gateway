import gc
import json
import time
from datetime import UTC, date, datetime, timedelta, timezone
from enum import Enum, auto
from types import SimpleNamespace
from typing import Annotated, Literal
from unittest.mock import MagicMock

import csp
import meteorjson
import numpy as np
import polars as pl
import pyarrow
import pytest
from csp import ts
from csp.typing import Numpy1DArray
from perspective import PerspectiveError, Server
from pydantic import BaseModel, ConfigDict, Field, PlainSerializer, field_serializer, model_serializer

from csp_gateway import (
    ChannelSelection,
    Column,
    Gateway,
    GatewayChannels,
    GatewayModule,
    GatewayStruct,
    MountPerspectiveTables,
    PerspectiveTransform,
    PerspectiveTransforms,
    Stage,
    State,
    TableConfig,
)
from csp_gateway.server.modules.web.perspective import apply_batch, migrate_perspective_layout
from csp_gateway.testing.harness import GatewayTestHarness
from csp_gateway.utils.struct import psp as psp_module
from csp_gateway.utils.struct.psp import PspArrowEncoder, psp_arrow_type, psp_schema


class MyTestEnum(Enum):
    a = auto()
    b = auto()
    c = auto()

    def __lt__(self, other):
        # so csp doesn't complain about memoization
        return self.value < other.value


class MyTestSubStruct(GatewayStruct):
    y: list[int]
    x: int = 1
    z: float


class MyTestStruct(GatewayStruct):
    sub: MyTestSubStruct
    z: MyTestEnum
    ncsp_sub: object


class MyTestOptionalSubStruct(GatewayStruct):
    sub_a: int | None


class MyTestOptionalStruct(GatewayStruct):
    i: int
    i_o: int | None
    ob: object
    ob_op: object | None
    l_i: [int]
    lt_i: list[int]
    lt_i_op: list[int] | None
    s: MyTestSubStruct
    s_op: MyTestSubStruct | None
    e: MyTestEnum
    e_op: MyTestEnum | None
    sub: MyTestOptionalSubStruct
    sub_op: MyTestOptionalSubStruct | None


class MyPyArrowStruct(GatewayStruct):
    d: date


def _table(cls, items, excluded=None, **kwargs):
    module = _ModuleStub()
    encoder = PspArrowEncoder(cls, excluded)
    MountPerspectiveTables.add_table(module, "t", encoder, **kwargs)
    table = module._table_insts["t"]
    if items:
        table.update(encoder.encode(items))
    return table


def _records(cls, items, excluded=None):
    return _table(cls, items, excluded).view().to_records()


def _records_with(cls, items, **kwargs):
    return _table(cls, items, **kwargs).view().to_records()


class _ModuleStub:
    def __init__(self):
        self._client = Server().new_local_client()
        self._table_insts = {}
        self._partial_tables = set()
        self.null_unset_fields = False


class GWC(GatewayChannels):
    test_channel: ts[MyTestStruct] = None
    list_channel: ts[list[MyTestStruct]] = None
    dict_channel: dict[str, ts[MyTestStruct]] = None
    dict_enum_channel: dict[MyTestEnum, ts[MyTestStruct]] = None
    index_channel: ts[MyTestStruct] = None
    limit_channel: ts[MyTestStruct] = None
    exclude_channel: ts[MyTestStruct] = None

    my_perspective: Server = Field(default_factory=Server)


class GWCUnused(GatewayChannels):
    a: ts[MyTestStruct] = None
    b: ts[MyTestStruct] = None
    c: ts[[MyTestStruct]] = None
    d: ts[[MyTestStruct]] = None
    e: dict[MyTestEnum, ts[MyTestStruct]] = None
    f: dict[MyTestEnum, ts[MyTestStruct]] = None


def test_inherited_container_annotation_schema():
    # Base declares container field
    class BaseModelWithContainer(BaseModel):
        arr: list[int] = None

    # Child has no own annotations for arr; relies on inherited annotation
    class ChildStruct(GatewayStruct, BaseModelWithContainer):
        pass

    schema = psp_schema(ChildStruct)
    # Ensure container element type is preserved as int, not str
    assert schema["arr"] is int


def test_csp_enum_schema():
    class Status(csp.Enum):
        READY = 1

    class StructWithCspEnum(GatewayStruct):
        status: Status

    assert psp_schema(StructWithCspEnum)["status"] is str


def test_annotated_csp_enum_array_schema():
    class Status(csp.Enum):
        READY = 1
        DONE = 2

    class StructWithCspEnumArray(GatewayStruct):
        statuses: Annotated[Numpy1DArray[Status], Field(description="Statuses")]
        values: Annotated[Numpy1DArray[float], Field(description="Values")]

    schema = psp_schema(StructWithCspEnumArray)
    assert schema["statuses"] is str
    assert schema["values"] is float

    value = StructWithCspEnumArray(statuses=np.array([Status.READY, Status.DONE], dtype=object))
    assert [row["statuses"] for row in _records(StructWithCspEnumArray, [value])] == ["READY", "DONE"]


def test_optional_annotated_array_schema():
    class StructWithOptionalArray(GatewayStruct):
        values: Annotated[Numpy1DArray[float], Field(description="Values")] | None = None

    assert psp_schema(StructWithOptionalArray)["values"] is float


def test_inherited_ndarray_annotation_schema():
    # Base declares numpy array field with element type
    class BaseModelWithArray(BaseModel):
        model_config = ConfigDict(arbitrary_types_allowed=True)

        arr_nd: Numpy1DArray[float] = np.array([1.0]).view(Numpy1DArray)

    # Child inherits without redeclaring annotation
    class ChildStruct(GatewayStruct, BaseModelWithArray):
        pass

    schema = psp_schema(ChildStruct)
    # Ensure ndarray element type is preserved as float, not str
    assert schema["arr_nd"] is float


def test_inherited_container_on_gatewaystruct():
    # Parent defines a container field on GatewayStruct
    class ParentGS(GatewayStruct):
        arr: list[int]

    # Child does not redeclare annotations
    class ChildGS(ParentGS):
        pass

    schema = psp_schema(ChildGS)
    assert schema["arr"] is int


def test_inherited_ndarray_on_gatewaystruct():
    class ParentGSArr(GatewayStruct):
        arr_nd: Numpy1DArray[float] = np.array([1.0]).view(Numpy1DArray)

    class ChildGSArr(ParentGSArr):
        pass

    schema = psp_schema(ChildGSArr)
    assert schema["arr_nd"] is float


def test_recursive_perspective_schema():
    schema = psp_schema(MyTestStruct)
    assert isinstance(schema, dict)
    assert schema == {
        "id": str,
        "timestamp": datetime,
        "sub.id": str,
        "sub.y": int,
        "sub.x": int,
        "sub.z": float,
        "sub.timestamp": datetime,
        "z": str,
    }

    schema = psp_schema(MyTestOptionalStruct)
    assert isinstance(schema, dict)
    assert schema == {
        "id": str,
        "timestamp": datetime,
        "i": int,
        "i_o": int,
        "l_i": int,
        "lt_i": int,
        "lt_i_op": int,
        "s.id": str,
        "s.y": int,
        "s.x": int,
        "s.z": float,
        "s.timestamp": datetime,
        "s_op.id": str,
        "s_op.y": int,
        "s_op.x": int,
        "s_op.z": float,
        "s_op.timestamp": datetime,
        "e": str,
        "e_op": str,
        "sub.id": str,
        "sub.sub_a": int,
        "sub.timestamp": datetime,
        "sub_op.id": str,
        "sub_op.sub_a": int,
        "sub_op.timestamp": datetime,
    }


def test_recursive_perspective_flattening():
    now = datetime.now(UTC).replace(tzinfo=UTC)
    now_ms = int(now.timestamp() * 1000)

    def flat(sub: MyTestSubStruct, **kwargs):
        o = MyTestStruct(sub=sub, timestamp=now, **kwargs)
        rows = _records(MyTestStruct, [o])
        return o, rows

    # List with 1 element
    sub = MyTestSubStruct(y=[1], timestamp=now)
    o, rows = flat(sub)
    assert rows == [{"id": o.id, "sub.id": sub.id, "sub.y": 1, "sub.x": 1, "sub.z": None, "sub.timestamp": now_ms, "timestamp": now_ms, "z": None}]

    sub = MyTestSubStruct(y=[1, 2, 3], timestamp=now)
    o, rows = flat(sub)
    assert [r["sub.y"] for r in rows] == [1, 2, 3]
    assert {r["id"] for r in rows} == {o.id}
    assert {r["sub.id"] for r in rows} == {sub.id}

    sub = MyTestSubStruct(y=[], timestamp=now)
    o, rows = flat(sub)
    assert len(rows) == 1 and rows[0]["sub.y"] is None and rows[0]["sub.x"] == 1

    for value in (float("nan"), float("inf"), float("-inf")):
        _, rows = flat(MyTestSubStruct(y=[], z=value, timestamp=now))
        assert rows[0]["sub.z"] is None

    _, rows = flat(MyTestSubStruct(y=[1], timestamp=now), z=MyTestEnum.b)
    assert rows[0]["z"] == "b"

    o = MyTestStruct(ncsp_sub=object(), timestamp=now)
    assert "ncsp_sub" not in psp_schema(MyTestStruct)
    assert _records(MyTestStruct, [o])[0]["id"] == o.id


def test_table_columns_match_flattened_schema():
    for cls in (MyTestStruct, MyTestOptionalStruct):
        assert sorted(_table(cls, []).schema()) == sorted(psp_schema(cls))


def test_multiple_lists_combine_as_a_cartesian_product():
    class Two(GatewayStruct):
        a: list[int]
        b: list[str]

    rows = _records(Two, [Two(a=[1, 2], b=["p", "q", "r"])])
    assert sorted((r["a"], r["b"]) for r in rows) == [(a, b) for a in (1, 2) for b in "pqr"]


def test_list_of_structs_flattens_under_the_field_name():
    class Item(GatewayStruct):
        k: str
        v: int

    class Order(GatewayStruct):
        items: list[Item]

    assert psp_schema(Order).keys() >= {"items.k", "items.v"}
    rows = _records(Order, [Order(items=[Item(k="a", v=1), Item(k="b", v=2)])])
    assert [(r["items.k"], r["items.v"]) for r in rows] == [("a", 1), ("b", 2)]


def test_dicts_are_json_strings_and_none_is_null():
    class WithDict(GatewayStruct):
        data: dict = None
        name: str = None

    assert psp_schema(WithDict)["data"] is str
    rows = _records(WithDict, [WithDict(data={"a": 1, "b": [1, 2]}, name="x"), WithDict()])
    assert meteorjson.loads(rows[0]["data"]) == {"a": 1, "b": [1, 2]}
    assert rows[1]["data"] is None and rows[1]["name"] is None


def test_dicts_of_scalars_are_arrow_maps_shown_as_json():
    class WithMap(GatewayStruct):
        tags: dict[str, int] = None

    encoder = PspArrowEncoder(WithMap)
    assert encoder.schema.field("tags").type == pyarrow.map_(pyarrow.string(), pyarrow.int64())
    assert psp_schema(WithMap)["tags"] is str
    rows = _records(WithMap, [WithMap(tags={"a": 1, "b": 2}), WithMap()])
    assert meteorjson.loads(rows[0]["tags"]) == {"a": 1, "b": 2}
    assert rows[1]["tags"] is None


def test_unset_fields_are_null():
    rows = _records(MyTestOptionalStruct, [MyTestOptionalStruct(i=1)])
    assert rows[0]["i"] == 1 and rows[0]["i_o"] is None and rows[0]["s.x"] is None


def test_exclusions_drop_nested_columns():
    excluded = {"sub": {"y"}, "z": True}
    columns = _table(MyTestStruct, [], excluded).schema()
    assert sorted(columns) == sorted(psp_schema(MyTestStruct, excluded))
    assert "sub.y" not in columns and "z" not in columns


def test_exclude_columns_schema():
    res = psp_schema(MyTestStruct)
    assert set(res.keys()) == {"z", "sub.y", "sub.x", "sub.z", "id", "timestamp", "sub.id", "sub.timestamp"}

    res = psp_schema(MyTestStruct, {"z"})
    assert set(res.keys()) == {"sub.y", "sub.x", "sub.z", "id", "timestamp", "sub.id", "sub.timestamp"}

    res = psp_schema(MyTestStruct, {"sub"})
    assert set(res.keys()) == {"z", "id", "timestamp"}

    res = psp_schema(MyTestStruct, {"sub": {"x"}})
    assert set(res.keys()) == {"z", "sub.y", "sub.z", "id", "timestamp", "sub.id", "sub.timestamp"}

    res = psp_schema(MyTestStruct, {"sub": {"x"}, "z": True})
    assert set(res.keys()) == {"sub.y", "sub.z", "id", "timestamp", "sub.id", "sub.timestamp"}


def test_pyarrow_conversion():
    now = datetime.now(UTC)
    now_date = now.date()
    encoder = PspArrowEncoder(MyPyArrowStruct)
    assert encoder.schema.field("d").type == pyarrow.date32()

    o = MyPyArrowStruct(timestamp=now, d=now_date)
    df = pl.from_arrow(encoder.encode([o]))
    assert df.head()["d"][0] == now_date

    #  Check nones are handled correctly
    o = MyPyArrowStruct(timestamp=None, d=None)
    df = pl.from_arrow(encoder.encode([o]))
    assert df.head()["d"][0] is None
    assert df.head()["timestamp"][0] is None

    naive = datetime(2024, 1, 1, 12)
    offset = datetime(2024, 1, 1, 14, tzinfo=timezone(timedelta(hours=2)))
    df = pl.from_arrow(encoder.encode([MyPyArrowStruct(timestamp=naive), MyPyArrowStruct(timestamp=offset)]))
    assert df["timestamp"].to_list() == [datetime(2024, 1, 1, 12, tzinfo=UTC)] * 2


def test_composite_index_keys_rows_by_every_field():
    class Quote(GatewayStruct):
        venue: str
        symbol: str
        px: float

    rows = [Quote(venue="A", symbol="X", px=1.0), Quote(venue="A", symbol="Y", px=2.0), Quote(venue="A", symbol="X", px=3.0)]
    table = _table(Quote, rows, index=["venue", "symbol"])
    assert sorted((r["symbol"], r["px"]) for r in table.view().to_records()) == [("X", 3.0), ("Y", 2.0)]
    assert sorted(table.schema()) == sorted(psp_schema(Quote))


def test_indexed_table_with_list_columns_is_rejected_at_creation():
    with pytest.raises(Exception, match="expanded list column"):
        MountPerspectiveTables.add_table(_ModuleStub(), "t", PspArrowEncoder(MyTestStruct), index="id")


def test_index_on_a_list_column_is_allowed():
    class Item(GatewayStruct):
        k: str
        v: int

    class Order(GatewayStruct):
        items: list[Item]

    module = _ModuleStub()
    MountPerspectiveTables.add_table(module, "orders", PspArrowEncoder(Order), index="items.k")
    table = module._table_insts["orders"]
    table.update(PspArrowEncoder(Order).encode([Order(items=[Item(k="a", v=1), Item(k="b", v=2)])]))
    assert table.size() == 2


class TestListFlatten:
    class Tagged(GatewayStruct):
        name: str = None
        values: list[float] = None

    def _module(self, **kwargs):
        module = _ModuleStub()
        encoder = PspArrowEncoder(self.Tagged)
        MountPerspectiveTables.add_table(module, "t", encoder, **kwargs)
        return module._table_insts["t"], encoder

    def test_stringify_keeps_a_list_in_one_cell_so_the_table_can_be_indexed(self):
        table, encoder = self._module(index="name", list_flatten="stringify")
        table.update(encoder.encode([self.Tagged(name="a", values=[1.0, 2.5])]))
        assert table.schema()["values"] == "string"
        assert [meteorjson.loads(r["values"]) for r in table.view().to_records()] == [[1.0, 2.5]]

    def test_cartesian_is_the_default(self):
        table, encoder = self._module()
        table.update(encoder.encode([self.Tagged(name="a", values=[1.0, 2.5])]))
        assert table.size() == 2

    def test_stringify_keeps_a_list_of_structs_in_one_cell(self):
        class Item(GatewayStruct):
            k: str

        class Order(GatewayStruct):
            items: list[Item]

        rows = _records_with(Order, [Order(items=[Item(k="a"), Item(k="b")])], list_flatten="stringify")
        assert [[item["k"] for item in meteorjson.loads(r["items"])] for r in rows] == [["a", "b"]]

    def test_stringify_formatted_writes_datetimes_as_text(self):
        class Stamped(GatewayStruct):
            when: list[datetime]

        rows = _records_with(Stamped, [Stamped(when=[datetime(2024, 1, 2, 3, 4, 5, tzinfo=UTC)])], list_flatten="stringify_formatted")
        assert meteorjson.loads(rows[0]["when"]) == ["2024-01-02 03:04:05.000"]

    def test_table_config_reaches_the_table(self):
        module = MountPerspectiveTables(tables={"a": TableConfig(list_flatten="stringify", map_flatten="pivot")})
        assert (module._get_effective_config("a").list_flatten, module._get_effective_config("a").map_flatten) == ("stringify", "pivot")
        assert (module._get_effective_config("b").list_flatten, module._get_effective_config("b").map_flatten) == (
            "cartesian",
            "stringify_formatted",
        )

    def test_a_table_entry_without_an_architecture_takes_the_defaults(self):
        module = MountPerspectiveTables(
            default_architecture="server",
            architectures={"b": "client-server"},
            tables={"a": TableConfig(limit=5), "b": TableConfig(limit=5), "c": TableConfig(architecture="client-server")},
        )
        assert [module._get_effective_config(name).architecture for name in "abcd"] == ["server", "client-server", "client-server", "server"]


class TestIndexAndLimit:
    def test_default_limit_gives_way_to_an_index(self):
        module = MountPerspectiveTables(default_limit=100, indexes={"a": "id"})
        assert (module._get_effective_config("a").index, module._get_effective_config("a").limit) == ("id", None)
        assert (module._get_effective_config("b").index, module._get_effective_config("b").limit) == (None, 100)

    def test_default_index_gives_way_to_a_limit(self):
        module = MountPerspectiveTables(default_index="id", limits={"a": 5}, indexes={"c": None})
        assert (module._get_effective_config("a").index, module._get_effective_config("a").limit) == (None, 5)
        assert (module._get_effective_config("b").index, module._get_effective_config("b").limit) == ("id", None)

    def test_opting_out_of_the_default_index_restores_the_default_limit(self):
        module = MountPerspectiveTables(default_index="id", default_limit=10, indexes={"c": None})
        assert (module._get_effective_config("c").index, module._get_effective_config("c").limit) == (None, 10)

    def test_both_on_one_table_is_left_for_perspective_to_reject(self):
        module = MountPerspectiveTables(indexes={"a": "id"}, limits={"a": 5})
        config = module._get_effective_config("a")
        assert (config.index, config.limit) == ("id", 5)
        with pytest.raises(ValueError, match="both `limit` and `index`"):
            MountPerspectiveTables.add_table(_ModuleStub(), "a", PspArrowEncoder(MyTestOptionalSubStruct), limit=5, index="id")


@pytest.mark.parametrize("use_external_perspective", [True, False])
def test_MountPerspectiveTables(use_external_perspective):
    module = MountPerspectiveTables(
        tables={"exclude": ["exclude_channel"]},
        limits={"limit_channel": 5},
        indexes={"index_channel": "id", "dict_channel": "id", "exclude_channel": None},
        excluded_table_columns={"index_channel": {"sub": {"y"}}, "dict_channel": {"sub": {"y"}}},
        layouts={
            "Test Layout": '{"sizes":[1],"detail":{"main":{"type":"split-area","orientation":"horizontal","children":[{"type":"split-area","orientation":"vertical","children":[{"type":"tab-area","widgets":["PERSPECTIVE_GENERATED_ID_1"],"currentIndex":0},{"type":"tab-area","widgets":["PERSPECTIVE_GENERATED_ID_4"],"currentIndex":0}],"sizes":[0.5,0.5]},{"type":"split-area","orientation":"vertical","children":[{"type":"tab-area","widgets":["PERSPECTIVE_GENERATED_ID_3"],"currentIndex":0},{"type":"tab-area","widgets":["PERSPECTIVE_GENERATED_ID_5"],"currentIndex":0}],"sizes":[0.5,0.5]}],"sizes":[0.5,0.5]}},"mode":"globalFilters","viewers":{"PERSPECTIVE_GENERATED_ID_1":{"plugin":"Datagrid","plugin_config":{"columns":{},"editable":false,"scroll_lock":true},"settings":false,"theme":"Pro Dark","group_by":["id"],"split_by":[],"columns":["timestamp","x","y"],"filter":[],"sort":[["timestamp","desc"]],"expressions":[],"aggregates":{"timestamp":"last","x":"last","id":"last","y":"last"},"master":false,"name":"basket","table":"basket","linked":false},"PERSPECTIVE_GENERATED_ID_4":{"plugin":"Datagrid","plugin_config":{"columns":{},"editable":false,"scroll_lock":true},"settings":false,"theme":"Pro Dark","group_by":["id"],"split_by":[],"columns":["timestamp","x","y"],"filter":[],"sort":[["timestamp","desc"]],"expressions":[],"aggregates":{"timestamp":"last","x":"last","id":"last","y":"last"},"master":false,"name":"example_list","table":"example_list","linked":false},"PERSPECTIVE_GENERATED_ID_3":{"plugin":"Datagrid","plugin_config":{"columns":{},"editable":false,"scroll_lock":true},"settings":false,"theme":"Pro Dark","group_by":["id"],"split_by":[],"columns":["timestamp","x","y"],"filter":[],"sort":[["timestamp","desc"]],"expressions":[],"aggregates":{"id":"last","x":"last","timestamp":"last","y":"last"},"master":false,"name":"example","table":"example","linked":false},"PERSPECTIVE_GENERATED_ID_5":{"plugin":"Datagrid","plugin_config":{"columns":{},"editable":false,"scroll_lock":true},"settings":false,"theme":"Pro Dark","group_by":["id"],"split_by":[],"columns":["timestamp","x","y"],"filter":[],"sort":[["timestamp","desc"]],"expressions":[],"aggregates":{"id":"last","timestamp":"last","x":"last","y":"last"},"master":false,"name":"never_ticks","table":"never_ticks","linked":false}}}'
        },
        update_interval=timedelta(seconds=0.5),
    )
    if use_external_perspective:
        module.perspective_field = "my_perspective"

    h = GatewayTestHarness(
        test_channels=[GWC.test_channel, GWC.list_channel, GWC.dict_channel, GWC.dict_enum_channel, GWC.index_channel, GWC.limit_channel],
        test_dynamic_keys={"dict_channel": ["test_key"]},
    )

    now = datetime.now(UTC).replace(tzinfo=UTC)

    # List with 1 element
    o = MyTestStruct(sub=MyTestSubStruct(y=[1], timestamp=now), timestamp=now)

    for _ in range(10):
        h.send(GWC.test_channel, o)
        h.send(GWC.list_channel, [o])
        h.send(GWC.dict_channel, {"test_key": o})
        h.send(GWC.dict_enum_channel, {MyTestEnum.a: o})
        h.send(GWC.limit_channel, o)
        h.send(GWC.index_channel, o)
    h.assert_ticked(GWC.test_channel, 10)
    h.assert_ticked(GWC.list_channel, 10)
    h.assert_ticked((GWC.dict_channel, "test_key"), 10)
    h.assert_ticked((GWC.dict_enum_channel, MyTestEnum.a), 10)
    h.assert_ticked(GWC.limit_channel, 10)
    h.assert_ticked(GWC.index_channel, 10)

    h.delay(2 * module.update_interval)  # So that the buffer is flushed
    channels = GWC()
    gateway = Gateway(modules=[h, module], channels=channels)
    csp.run(gateway.graph, starttime=datetime(2023, 1, 1), endtime=timedelta(5))

    # The graph runs, which is a good sign. Now look at the contents of the tables more closely

    if use_external_perspective:
        psp = channels.my_perspective  # Confirm we use the manager from the channels in the tests that follow
    else:
        psp = module._server

    assert sorted(psp.new_local_client().get_hosted_table_names()) == sorted(
        [
            GWC.test_channel,
            GWC.list_channel,
            GWC.dict_channel,
            GWC.dict_enum_channel,
            GWC.index_channel,
            GWC.limit_channel,
        ]
    )

    def table_len(name):
        return len(psp.new_local_client().open_table(name).view().to_json())

    assert table_len(GWC.test_channel) == 10
    assert table_len(GWC.list_channel) == 10

    assert table_len(GWC.dict_channel) == 1  # Because of index
    assert table_len(GWC.dict_enum_channel) == 10
    assert table_len(GWC.limit_channel) == 5
    assert table_len(GWC.index_channel) == 1


@pytest.mark.parametrize("exclude_columns", [True, False])
def test_MountPerspectiveTables_exclude_columns(exclude_columns):
    if exclude_columns:
        excluded_table_columns = {"test_channel": {"z"}, "list_channel": {"sub": {"y"}}, "dict_channel": {"sub": {"y": True, "x": True}}}
    else:
        excluded_table_columns = {}

    module = MountPerspectiveTables(
        excluded_table_columns=excluded_table_columns,
        update_interval=timedelta(seconds=0.5),
    )

    h = GatewayTestHarness(
        test_channels=[GWC.test_channel, GWC.list_channel, GWC.dict_channel, GWC.exclude_channel],
        test_dynamic_keys={"dict_channel": ["test_key"]},
    )

    now = datetime.now(UTC).replace(tzinfo=UTC)

    # List with 1 element
    o = MyTestStruct(sub=MyTestSubStruct(y=[1], timestamp=now), timestamp=now)

    h.send(GWC.test_channel, o)
    h.send(GWC.list_channel, [o])
    h.send(GWC.dict_channel, {"test_key": o})
    h.send(GWC.exclude_channel, o)

    h.delay(2 * module.update_interval)  # So that the buffer is flushed
    channels = GWC()
    gateway = Gateway(modules=[h, module], channels=channels)
    csp.run(gateway.graph, starttime=datetime(2023, 1, 1), endtime=timedelta(5))

    def table_columns(name):
        return set(module._server.new_local_client().open_table(name).columns())

    def table_len(name):
        return len(module._server.new_local_client().open_table(name).view().to_json())

    if exclude_columns:
        assert table_columns(GWC.test_channel) == {"sub.y", "sub.x", "sub.z", "id", "timestamp", "sub.id", "sub.timestamp"}
        assert table_columns(GWC.list_channel) == {"z", "sub.x", "sub.z", "id", "timestamp", "sub.id", "sub.timestamp"}
        assert table_columns(GWC.dict_channel) == {"z", "sub.z", "id", "timestamp", "sub.id", "sub.timestamp"}

    else:
        assert table_columns(GWC.test_channel) == {"z", "sub.y", "sub.x", "sub.z", "id", "timestamp", "sub.id", "sub.timestamp"}
        assert table_columns(GWC.list_channel) == {"z", "sub.y", "sub.x", "sub.z", "id", "timestamp", "sub.id", "sub.timestamp"}
        assert table_columns(GWC.dict_channel) == {"z", "sub.y", "sub.x", "sub.z", "id", "timestamp", "sub.id", "sub.timestamp"}

    assert table_columns(GWC.exclude_channel) == {"z", "sub.y", "sub.x", "sub.z", "id", "timestamp", "sub.id", "sub.timestamp"}

    assert table_len(GWC.test_channel) == 1
    assert table_len(GWC.list_channel) == 1
    assert table_len(GWC.dict_channel) == 1
    assert table_len(GWC.exclude_channel) == 1


def test_exclude_unused_tables():
    channels = GWCUnused()
    psp_module = MountPerspectiveTables()

    class MyTestModule(GatewayModule):
        def connect(self, channels):
            channels.set_channel(GWCUnused.a, csp.const(MyTestStruct()))
            channels.set_channel(GWCUnused.c, csp.const([MyTestStruct()]))
            channels.set_channel(GWCUnused.e, csp.const(MyTestStruct()), MyTestEnum.a)

    gateway = Gateway(modules=[psp_module, MyTestModule()], channels=channels)

    # Build gateway - this will wire unused channels with null_ts
    csp.run(gateway.graph, starttime=datetime(2023, 1, 1), endtime=timedelta(5))

    # Mock out startup
    gateway.output = MagicMock()
    gateway.graph_build_failed = False
    gateway.running = True
    gateway.output.is_alive.return_value = True

    # Build web to run perspective table pruning
    gateway._build_web(ui=True, timeout=1, _in_test=True)

    # Assert that tables were pruned
    assert sorted(psp_module._unused_tables) == sorted(["b", "d", "f"])


def test_additional_tables():
    """Test that additional_tables creates duplicate tables from the same channel with different config."""
    from csp_gateway.server.modules.web.perspective import AdditionalTableConfig

    module = MountPerspectiveTables(
        tables={"include": ["test_channel", "limit_channel"]},
        indexes={"test_channel": "id"},
        excluded_table_columns={"test_channel": {"sub": {"y"}}},
        limits={"limit_channel": 5},
        additional_tables={
            "test_channel_no_index": AdditionalTableConfig(
                channel="test_channel",
                # no index, no limit - raw append
            ),
            "test_channel_limited": AdditionalTableConfig(
                channel="test_channel",
                limit=3,
            ),
            "limit_channel_full": AdditionalTableConfig(
                channel="limit_channel",
                # no limit override - gets all rows
            ),
        },
        update_interval=timedelta(seconds=0.5),
    )

    h = GatewayTestHarness(
        test_channels=[GWC.test_channel, GWC.limit_channel],
    )

    now = datetime.now(UTC).replace(tzinfo=UTC)
    o = MyTestStruct(sub=MyTestSubStruct(y=[1], timestamp=now), timestamp=now)

    for _ in range(10):
        h.send(GWC.test_channel, o)
        h.send(GWC.limit_channel, o)
    h.assert_ticked(GWC.test_channel, 10)
    h.assert_ticked(GWC.limit_channel, 10)

    h.delay(2 * module.update_interval)  # So that the buffer is flushed
    channels = GWC()
    gateway = Gateway(modules=[h, module], channels=channels)
    csp.run(gateway.graph, starttime=datetime(2023, 1, 1), endtime=timedelta(5))

    psp = module._server

    # All tables should be registered
    table_names = sorted(psp.new_local_client().get_hosted_table_names())
    assert "test_channel" in table_names
    assert "test_channel_no_index" in table_names
    assert "test_channel_limited" in table_names
    assert "limit_channel" in table_names
    assert "limit_channel_full" in table_names

    def table_len(name):
        return len(psp.new_local_client().open_table(name).view().to_json())

    # test_channel has index="id", so all rows collapse to 1
    assert table_len("test_channel") == 1
    # test_channel_no_index has no index, all 10 rows kept
    assert table_len("test_channel_no_index") == 10
    # test_channel_limited has limit=3, so at most 3 rows
    assert table_len("test_channel_limited") == 3

    # limit_channel has limit=5
    assert table_len("limit_channel") == 5
    # limit_channel_full has no limit, all 10 rows
    assert table_len("limit_channel_full") == 10


def test_additional_tables_with_dict_channel():
    """Test that additional_tables works with dict basket channels."""
    from csp_gateway.server.modules.web.perspective import AdditionalTableConfig

    module = MountPerspectiveTables(
        tables={"include": ["dict_channel"]},
        indexes={"dict_channel": "id"},
        excluded_table_columns={"dict_channel": {"sub": {"y"}}},
        additional_tables={
            "dict_channel_no_index": AdditionalTableConfig(
                channel="dict_channel",
                # no index - keeps all rows
            ),
        },
        update_interval=timedelta(seconds=0.5),
    )

    h = GatewayTestHarness(
        test_channels=[GWC.dict_channel],
        test_dynamic_keys={"dict_channel": ["test_key"]},
    )

    now = datetime.now(UTC).replace(tzinfo=UTC)
    o = MyTestStruct(sub=MyTestSubStruct(y=[1], timestamp=now), timestamp=now)

    for _ in range(5):
        h.send(GWC.dict_channel, {"test_key": o})
    h.assert_ticked((GWC.dict_channel, "test_key"), 5)

    h.delay(2 * module.update_interval)
    channels = GWC()
    gateway = Gateway(modules=[h, module], channels=channels)
    csp.run(gateway.graph, starttime=datetime(2023, 1, 1), endtime=timedelta(5))

    psp = module._server

    def table_len(name):
        return len(psp.new_local_client().open_table(name).view().to_json())

    # dict_channel has index="id", collapses to 1 row
    assert table_len("dict_channel") == 1
    # dict_channel_no_index has no index, all 5 rows kept
    assert table_len("dict_channel_no_index") == 5


def test_additional_tables_invalid_channel():
    """Test that referencing a non-existent channel raises an error."""
    from csp_gateway.server.modules.web.perspective import AdditionalTableConfig

    module = MountPerspectiveTables(
        tables={"include": ["test_channel"]},
        additional_tables={
            "bogus_table": AdditionalTableConfig(
                channel="nonexistent_channel",
            ),
        },
        update_interval=timedelta(seconds=0.5),
    )

    h = GatewayTestHarness(
        test_channels=[GWC.test_channel],
    )

    now = datetime.now(UTC).replace(tzinfo=UTC)
    o = MyTestStruct(sub=MyTestSubStruct(y=[1], timestamp=now), timestamp=now)
    h.send(GWC.test_channel, o)

    channels = GWC()
    gateway = Gateway(modules=[h, module], channels=channels)
    with pytest.raises(ValueError, match="references channel 'nonexistent_channel'"):
        csp.run(gateway.graph, starttime=datetime(2023, 1, 1), endtime=timedelta(5))


def test_tables_unified_api():
    """Test the new unified tables API where everything is configured via tables dict."""
    from csp_gateway.server.modules.web.perspective import TableConfig

    module = MountPerspectiveTables(
        tables={
            # Primary table with config override (channel == table_name when omitted)
            "test_channel": TableConfig(index="id", excluded_columns={"sub": {"y"}}),
            # Primary table with limit
            "limit_channel": TableConfig(limit=5),
            # Additional table: same channel, different config
            "test_channel_no_index": TableConfig(channel="test_channel"),
            "test_channel_limited": TableConfig(channel="test_channel", limit=3),
        },
        channel_selection={"exclude": ["dict_channel", "dict_enum_channel", "index_channel", "exclude_channel"]},
        update_interval=timedelta(seconds=0.5),
    )

    h = GatewayTestHarness(
        test_channels=[GWC.test_channel, GWC.limit_channel],
    )

    now = datetime.now(UTC).replace(tzinfo=UTC)
    o = MyTestStruct(sub=MyTestSubStruct(y=[1], timestamp=now), timestamp=now)

    for _ in range(10):
        h.send(GWC.test_channel, o)
        h.send(GWC.limit_channel, o)
    h.assert_ticked(GWC.test_channel, 10)
    h.assert_ticked(GWC.limit_channel, 10)

    h.delay(2 * module.update_interval)
    channels = GWC()
    gateway = Gateway(modules=[h, module], channels=channels)
    csp.run(gateway.graph, starttime=datetime(2023, 1, 1), endtime=timedelta(5))

    psp = module._server

    def table_len(name):
        return len(psp.new_local_client().open_table(name).view().to_json())

    # test_channel has index="id" via TableConfig, collapses to 1
    assert table_len("test_channel") == 1
    # test_channel_no_index has no index, keeps all 10
    assert table_len("test_channel_no_index") == 10
    # test_channel_limited has limit=3
    assert table_len("test_channel_limited") == 3
    # limit_channel has limit=5
    assert table_len("limit_channel") == 5


class TestLayoutMigration:
    V4_LAYOUT = json.dumps(
        {
            "sizes": [0.2, 0.8],
            "detail": {
                "main": {
                    "type": "split-area",
                    "orientation": "vertical",
                    "sizes": [0.3, 0.7],
                    "children": [
                        {"type": "tab-area", "widgets": ["A"], "currentIndex": 0},
                        {"type": "tab-area", "widgets": ["B", "C"], "currentIndex": 1},
                    ],
                }
            },
            "master": {"sizes": [1], "widgets": ["M"]},
            "mode": "globalFilters",
            "viewers": {
                "A": {"table": "example", "plugin": "Datagrid"},
                "B": {"table": "example", "plugin": "Treemap"},
                "C": {"table": "other", "plugin": "Datagrid"},
                "M": {"table": "example", "plugin": "Datagrid", "group_by": ["id"]},
            },
        }
    )

    @staticmethod
    def _tabs(node):
        if node["type"] == "tab-layout":
            return list(node["tabs"])
        return [tab for child in node["children"] for tab in TestLayoutMigration._tabs(child)]

    @staticmethod
    def _assert_valid(layout: str):
        from perspective import validate

        validate(
            "workspace",
            {key: value for key, value in json.loads(layout).items() if key not in ("closed_channels", "retained_panel_configs_by_table")},
        )

    def test_v4_layout_becomes_a_valid_workspace(self):
        migrated = migrate_perspective_layout(self.V4_LAYOUT)
        self._assert_valid(migrated)
        assert {"viewers", "detail", "master", "mode"}.isdisjoint(json.loads(migrated))

    def test_every_placed_panel_is_kept(self):
        migrated = json.loads(migrate_perspective_layout(self.V4_LAYOUT))
        assert sorted(migrated["panels"]) == ["A", "B", "C", "M"]
        assert sorted(self._tabs(migrated["layout"])) == ["A", "B", "C", "M"]
        assert migrated["masters"] == ["M"]
        assert migrated["panels"]["M"]["group_by"] == ["id"]

    def test_panel_configs_are_migrated(self):
        layout = json.loads(self.V4_LAYOUT)
        layout["viewers"]["A"]["name"] = "Named"
        migrated = json.loads(migrate_perspective_layout(json.dumps(layout)))
        assert migrated["panels"]["A"]["title"] == "Named"
        assert "name" not in migrated["panels"]["A"]

    def test_dropped_information_is_warned_of(self):
        layout = json.loads(self.V4_LAYOUT)
        layout["viewers"]["orphan"] = {"table": "example", "plugin": "Datagrid"}
        with pytest.warns(UserWarning, match="layout/viewers/orphan: dropped by"):
            migrated = json.loads(migrate_perspective_layout(json.dumps(layout)))
        assert "orphan" not in migrated["panels"]

    def test_migration_is_idempotent(self):
        once = migrate_perspective_layout(self.V4_LAYOUT)
        assert json.loads(migrate_perspective_layout(once)) == json.loads(once)

    def test_current_layouts_are_stamped_and_keep_spaday_keys(self):
        retained = {"example": {"plugin": "Datagrid", "table": "example"}}
        layout = {"layout": {"type": "tab-layout", "tabs": ["A"]}, "panels": {"A": {"table": "example"}}, "closed_channels": retained}
        migrated = json.loads(migrate_perspective_layout(json.dumps(layout)))
        assert migrated["panels"] == {"A": {"table": "example"}}
        assert migrated["closed_channels"] == retained
        assert "version" in migrated

    def test_v5_layout_with_legacy_metadata_is_left_or_made_valid(self):
        layout = json.dumps({"layout": {"type": "tab-layout", "tabs": ["A"]}, "panels": {"A": {"table": "example"}}, "viewers": {}})
        migrated = migrate_perspective_layout(layout)
        if migrated != layout:
            self._assert_valid(migrated)

    @pytest.mark.parametrize("layout", ["", "not json", "[]", "1"])
    def test_non_layout_input_passes_through(self, layout):
        assert migrate_perspective_layout(layout) == layout

    @pytest.mark.parametrize(
        "root",
        ["invalid", {"type": "split-area", "children": [None]}, {"type": "split-area", "children": 1}],
    )
    def test_malformed_legacy_layout_does_not_break_configuration(self, root):
        layout = json.dumps({"viewers": {}, "detail": {"main": root}})
        module = MountPerspectiveTables(layouts={"Malformed": layout})
        if module.layouts["Malformed"] != layout:
            self._assert_valid(module.layouts["Malformed"])

    def test_configured_layouts_are_migrated_on_validation(self):
        module = MountPerspectiveTables(layouts={"Server Defined Layout": self.V4_LAYOUT})
        migrated = json.loads(module.layouts["Server Defined Layout"])
        assert {"layout", "masters", "panels"} <= migrated.keys()

    def test_demo_layout_migrates_to_a_valid_workspace(self):
        from pathlib import Path

        from omegaconf import OmegaConf

        import csp_gateway

        config = OmegaConf.load(Path(csp_gateway.__file__).parent / "server/config/gateway/omnibus.yaml")
        layout = config.modules.mount_perspective_tables.layouts["Server Defined Layout"]
        self._assert_valid(migrate_perspective_layout(layout))


class TestServerViews:
    FLAT = {"table": "base", "group_by": ["g"], "columns": ["v"], "aggregates": {"v": "sum"}, "group_rollup_mode": "flat"}

    @staticmethod
    def _module(**config):
        module = MountPerspectiveTables(**config)
        module._server = Server()
        module._client = module._server.new_local_client()
        module._table_insts = {}
        source = module._client.table({"k": "string", "g": "string", "v": "float"}, index="k", name="base")
        source.update([{"k": "1", "g": "x", "v": 1.0}, {"k": "2", "g": "y", "v": 2.0}])
        module._add_server_views()
        return module, source

    def test_any_perspective_view_setting_is_accepted(self):
        module = MountPerspectiveTables(server_views={"by_g": self.FLAT})
        assert module.server_views["by_g"]["group_rollup_mode"] == "flat"

    def test_configs_are_left_as_given(self):
        module = MountPerspectiveTables(server_views={"by_g": {"table": "base", "group_by": ["g"]}})
        assert module.server_views["by_g"] == {"table": "base", "group_by": ["g"]}

    @pytest.mark.parametrize(
        ("config", "match"),
        [
            ({"group_by": ["g"]}, "must specify a base 'table'"),
            ({"table": "base"}, "at least one view operation"),
            ({"table": "base", "row_pivots": ["g"]}, "not a valid Perspective view"),
        ],
    )
    def test_invalid_configs_are_rejected(self, config, match):
        with pytest.raises(ValueError, match=match):
            MountPerspectiveTables(server_views={"bad": config})

    def test_flat_grouped_view_is_indexed_by_its_groups(self):
        module, _ = self._module(server_views={"by_g": self.FLAT})
        assert module._table_insts["by_g"].get_index() == "g"

    def test_replica_of_a_flat_grouped_view_follows_groups_that_empty(self):
        module, source = self._module(server_views={"by_g": self.FLAT})
        derived = module._table_insts["by_g"]
        view = module._server.new_local_client().open_table("by_g").view()
        replica = module._server.new_local_client().table(view)
        assert replica.get_index() == "g"

        source.update([{"k": "1", "g": "y", "v": 10.0}])
        source.remove(["2"])
        source.update([{"k": "3", "g": "z", "v": 5.0}])
        expected = sorted(derived.view().to_records(), key=lambda row: row["g"])
        assert expected == [{"g": "y", "v": 10.0}, {"g": "z", "v": 5.0}]

        def replica_rows():
            return sorted(replica.view().to_records(), key=lambda row: row["g"])

        deadline = time.monotonic() + 2
        while replica_rows() != expected and time.monotonic() < deadline:
            time.sleep(0.05)
        assert replica_rows() == expected

    def test_unindexed_grouped_view_warns_in_client_server_mode(self, caplog):
        config = {**self.FLAT, "group_rollup_mode": "rollup"}
        with caplog.at_level("WARNING"):
            module, _ = self._module(server_views={"by_g": config})
        assert module._table_insts["by_g"].get_index() is None
        assert "keep groups that empty" in caplog.text

    def test_unindexed_grouped_view_does_not_warn_in_server_mode(self, caplog):
        config = {**self.FLAT, "group_rollup_mode": "rollup"}
        with caplog.at_level("WARNING"):
            self._module(server_views={"by_g": config}, architectures={"by_g": "server"})
        assert "keep groups that empty" not in caplog.text


class _Color(Enum):
    RED = 1
    BLUE = 2


class _CspColor(csp.Enum):
    RED = 1
    BLUE = 2


class _Leaf(GatewayStruct):
    n: int
    when: datetime


class _HoldsLeaf(GatewayStruct):
    x: int
    leaf: _Leaf


class _Wide(GatewayStruct):
    i: int
    f: float
    s: str
    flag: bool
    d: date
    opt: int | None = None
    color: _Color
    csp_color: _CspColor
    colors: list[_Color] = []
    leaf: _Leaf
    leaves: list[_Leaf] = []
    ints: list[int] = []
    arr: Numpy1DArray[float] = np.array([])
    tags: dict[str, int] = {}
    blob: dict = {}
    nested_blob: dict[str, list[int]] = {}


class _Serialized(GatewayStruct):
    x: int

    @field_serializer("x")
    def _double(self, value: int) -> int:
        return value * 2


def _wide_records():
    now = datetime(2026, 11, 16, 12, 0, 0)
    leaf = _Leaf(n=1, when=now)
    return [
        _Wide(
            i=1,
            f=1.5,
            s="a",
            flag=True,
            d=date(2026, 11, 16),
            opt=3,
            color=_Color.RED,
            csp_color=_CspColor.BLUE,
            colors=[_Color.RED, _Color.BLUE],
            leaf=leaf,
            leaves=[leaf, _Leaf(n=2, when=now.replace(tzinfo=UTC))],
            ints=[1, 2, 3],
            arr=np.array([0.5, 1.5]),
            tags={"a": 1, "b": 2},
            blob={"k": [1, {"x": now}]},
            nested_blob={"a": [1, 2]},
            timestamp=now,
        ),
        _Wide(i=2, s="b", color=_Color.BLUE),
        _Wide(i=3, opt=None, colors=[], leaves=[], ints=[], arr=np.array([]), tags={}, blob={}, nested_blob={}),
    ]


class TestAttributeEncoder:
    def test_encoding_makes_no_per_record_objects_for_the_garbage_collector(self):
        now = datetime(2026, 11, 16, 12, 0, 0)
        records = [_HoldsLeaf(x=i, leaf=_Leaf(n=i, when=now)) for i in range(5_000)] + [_HoldsLeaf(leaf=_Leaf()) for _ in range(5_000)]
        encoder = PspArrowEncoder(_HoldsLeaf)
        assert encoder._attributes is not None
        collections = []

        def on_collect(phase, info):
            if phase == "start":
                collections.append(info["generation"])

        enabled, threshold = gc.isenabled(), gc.get_threshold()
        gc.collect()
        gc.enable()
        gc.set_threshold(100, 10, 10)
        gc.callbacks.append(on_collect)
        try:
            encoder.encode_ipc(records)
        finally:
            gc.callbacks.remove(on_collect)
            gc.set_threshold(*threshold)
            if not enabled:
                gc.disable()
        assert len(collections) < 10, collections
        assert encoder.encode(records).to_pylist() == encoder._encode_dumped(records).to_pylist()


class _TextUnion(GatewayStruct):
    tenor: str | _CspColor | None = None
    shade: str | _Color = "plain"


class _Part(GatewayStruct):
    name: str
    color: _Color
    qty: float


class _Summarized(GatewayStruct):
    x: int = 0
    parts: list[_Part] = []


def _summarize_parts(record: _Summarized) -> str | None:
    assert all(isinstance(part, _Part) for part in record.parts)
    return " | ".join(f"{part.name} {part.color.name} {part.qty:g}" for part in record.parts) or None


_SUMMARY = PerspectiveTransforms.columns(parts=Column(str, _summarize_parts))


class _Tagged(GatewayStruct):
    tags: list[str]
    colors: list[_Color] = []
    limits: dict = {}
    parts: list[_Part] = []


class _Book:
    """A book of positions, of no base class."""

    def __init__(self, account=None, total=None, legs=()):
        if account is not None:
            self.account = account
        self.total = total
        self.legs = list(legs)


_BOOK_COLUMNS = PerspectiveTransforms.columns(
    account=str, total=float, legs=Column(list[float], lambda book: book.legs), n=Column(int, lambda book: len(book.legs))
)
_BOOK_SCHEMA = pyarrow.schema([("account", pyarrow.string()), ("total", pyarrow.float64())])


def _book_table(books: list) -> pyarrow.Table:
    return pyarrow.Table.from_arrays([pyarrow.array([b.account for b in books]), pyarrow.array([b.total for b in books])], schema=_BOOK_SCHEMA)


def _two_parts():
    return [_Part(name="a", color=_Color.RED, qty=1), _Part(name="b", color=_Color.BLUE, qty=2.5)]


class TestFieldOverrides:
    @staticmethod
    def _both(struct_type, records, excluded=None):
        encoder = PspArrowEncoder(struct_type, excluded)
        fast, dumped = encoder.encode(records).to_pylist(), encoder._encode_dumped(records).to_pylist()
        assert encoder._attributes is not None
        assert fast == dumped
        return fast

    def test_text_unions_are_one_text_column(self):
        schema = psp_schema(_TextUnion)
        assert schema["tenor"] is str and schema["shade"] is str
        rows = self._both(_TextUnion, [_TextUnion(tenor=_CspColor.RED, shade=_Color.BLUE), _TextUnion(tenor="3M"), _TextUnion()])
        assert [(row["tenor"], row["shade"]) for row in rows] == [("RED", "BLUE"), ("3M", "plain"), (None, "plain")]
        assert _records(_TextUnion, [_TextUnion(tenor=_CspColor.BLUE)])[0]["tenor"] == "BLUE"

    def test_text_unions_can_be_excluded(self):
        assert "tenor" not in psp_schema(_TextUnion, {"tenor"})
        assert "tenor" not in PspArrowEncoder(_TextUnion, {"tenor"}).schema.names

    def test_unions_of_other_types_are_still_dropped(self):
        class Mixed(GatewayStruct):
            v: str | int = 0

        assert "v" not in psp_schema(Mixed)

    def test_psp_arrow_type(self):
        assert psp_arrow_type(float) == pyarrow.float64()
        assert psp_arrow_type(bool) == pyarrow.bool_()
        assert psp_arrow_type(int | None) == pyarrow.int64()
        assert psp_arrow_type(list[str]) == pyarrow.list_(pyarrow.string())
        assert psp_arrow_type(datetime) == pyarrow.timestamp("us", tz="UTC")
        assert psp_arrow_type(dict) is None
        assert psp_arrow_type(_Color) is None


class _TransformedChannels(GatewayChannels):
    summarized: Annotated[ts[_Summarized], _SUMMARY] = None
    stateful: Annotated[ts[_Summarized], State(keyby="id"), _SUMMARY, Stage()] = None
    books: Annotated[ts[_Book], _BOOK_COLUMNS] = None
    book_list: Annotated[ts[list[_Book]], PerspectiveTransforms.batch(_BOOK_SCHEMA, _book_table)] = None


class _RefusedChannels(GatewayChannels):
    undeclared: ts[_Book] = None
    twice: Annotated[ts[_Summarized], _SUMMARY, PerspectiveTransforms.stringify_lists()] = None


class TestPerspectiveTransforms:
    @staticmethod
    def _both(encoder, records):
        fast, dumped = encoder.encode(records).to_pylist(), encoder._encode_dumped(records).to_pylist()
        assert encoder._attributes is not None
        assert fast == dumped
        return fast

    def test_a_column_takes_the_place_of_a_field(self):
        encoder = _SUMMARY.encoder(_Summarized)
        assert encoder.schema.field("parts").type == pyarrow.string()
        records = [_Summarized(parts=_two_parts()), _Summarized()]
        assert [row["parts"] for row in self._both(encoder, records)] == ["a RED 1 | b BLUE 2.5", None]
        table = Server().new_local_client().table(encoder.empty_ipc(), index="id")
        table.update(encoder.encode_ipc(records))
        assert table.size() == 2 and table.schema()["parts"] == "string"

    def test_a_column_does_not_dump_the_records(self, monkeypatch):
        encoder = _SUMMARY.encoder(_Summarized)

        def no_dump(self, *args, **kwargs):
            raise AssertionError("a declared column is read off the record")

        monkeypatch.setattr(_Summarized, "model_dump", no_dump)
        assert encoder.encode([_Summarized(parts=_two_parts())]).to_pylist()[0]["parts"] == "a RED 1 | b BLUE 2.5"

    def test_a_column_can_be_excluded(self):
        encoder = _SUMMARY.encoder(_Summarized, {"parts"})
        assert "parts" not in encoder.schema.names
        assert encoder._dumped_rows._fill_declared is None

    def test_a_column_that_is_no_field_follows_the_fields(self):
        encoder = PerspectiveTransforms.columns(count=Column(int, lambda record: len(record.parts))).encoder(_Summarized)
        assert encoder.schema.names == ["id", "timestamp", "x", "parts", "count"]
        rows = self._both(encoder, [_Summarized(parts=_two_parts()), _Summarized()])
        assert [row["count"] for row in rows] == [2, 0]
        assert "count" not in PerspectiveTransforms.columns(count=int).encoder(_Summarized, {"count"}).schema.names

    def test_a_column_of_a_type_alone_reads_the_attribute(self):
        limits = pyarrow.struct([("low", pyarrow.float64()), ("high", pyarrow.float64())])
        encoder = PerspectiveTransforms.columns({"limits": limits}).encoder(_Tagged)
        rows = self._both(encoder, [_Tagged(limits={"low": 1, "high": 2.5}), _Tagged(limits={"low": 3})])
        assert [row["limits"] for row in rows] == [{"low": 1.0, "high": 2.5}, {"low": 3.0, "high": None}]
        table = Server().new_local_client().table(encoder.empty_ipc())
        assert (table.schema()["limits.low"], table.schema()["limits.high"]) == ("float", "float")

    def test_a_column_that_reads_an_unset_field_is_left_out_of_a_partial_batch(self):
        count = Column(int, lambda record: len(record.tags or ()))
        records = [_Tagged(id="a"), _Tagged(id="b", tags=["x"])]
        for transform in (PerspectiveTransforms.columns(tags=list[str], n=count), PerspectiveTransforms.stringify_lists()):
            encoder = transform.encoder(_Tagged)
            assert encoder.encode(records).column("tags").to_pylist()[0] is None
            partial = encoder.encode(records, partial=True)
            assert "tags" not in partial.column_names
            assert encoder._encode_dumped(records, partial=True).column_names == partial.column_names
            assert encoder.encode(records[::-1], partial=True).column("tags").to_pylist()[1] is None
        # The column that is no field is computed whatever the record sets.
        assert partial.column_names[-1] != "n" and PerspectiveTransforms.columns(n=count).encoder(_Tagged).encode(records, partial=True).column(
            "n"
        ).to_pylist() == [0, 1]

    def test_a_computed_column_is_sent_whatever_the_record_sets(self):
        """One in place of an unset field included, as the index of a table can be."""
        key = Column(str, lambda record: f"{record.id}/{len(record.tags or ())}")
        encoder = PerspectiveTransforms.columns(tags=key).encoder(_Tagged)
        table = Server().new_local_client().table(encoder.empty_ipc(), index="tags", list_flatten="stringify")
        for record in (_Tagged(id="a"), _Tagged(id="b"), _Tagged(id="a", limits={"x": 1})):
            table.update(encoder.encode_ipc([record], partial=True))
            assert (
                encoder._encode_dumped([record], partial=True).column("tags").to_pylist()
                == encoder.encode([record], partial=True).column("tags").to_pylist()
            )
        assert sorted(row["tags"] for row in table.view().to_records()) == ["a/0", "b/0"]

    def test_a_column_reads_a_field_that_model_dump_leaves_out(self):
        class Hidden(GatewayStruct):
            secret: str = Field("s", exclude=True)
            x: int = 0

            @model_serializer(mode="wrap")
            def _as_is(self, handler):
                return handler(self)

        encoder = PerspectiveTransforms.columns(secret=str).encoder(Hidden)
        assert encoder._attributes is None
        assert encoder.encode([Hidden(secret="shh")], partial=True).column("secret").to_pylist() == ["shh"]

    def test_the_model_dump_path_warns_of_a_dropped_field_once(self, caplog):
        class Dumped(_Tagged):
            def _implicitly_unset(self):
                return super()._implicitly_unset()

        encoder = PerspectiveTransforms.stringify_lists().encoder(Dumped)
        assert encoder._attributes is None
        with caplog.at_level("WARNING"):
            encoder.encode([Dumped(id="a")], partial=True)
        assert "dropped" not in caplog.text
        with caplog.at_level("WARNING"):
            encoder.encode([Dumped(id="a"), Dumped(id="b", tags=["x"])], partial=True)
        assert "dropped ['tags']" in caplog.text

    @pytest.mark.parametrize("transform", [PerspectiveTransforms.stringify_lists(), PerspectiveTransforms.columns(tags=list[str])])
    def test_a_partial_update_keeps_the_value_of_a_declared_column(self, transform):
        encoder = transform.encoder(_Tagged)
        table = Server().new_local_client().table(encoder.empty_ipc(), index="id", list_flatten="stringify")
        table.update(encoder.encode_ipc([_Tagged(id="a", tags=["kept"], limits={"x": 1})], partial=True))
        table.update(encoder.encode_ipc([_Tagged(id="a", limits={"x": 2})], partial=True))
        (row,) = table.view().to_records()
        assert row["tags"] in ("[kept]", '["kept"]') and row["limits"] == '{"x":2}'

    def test_a_described_column_that_perspective_flattens(self):
        class Keyed(GatewayStruct):
            tags: dict = Field(default_factory=dict, description="The tags.")
            name: str = Field("", description="The name.")

        struct = pyarrow.struct([("x", pyarrow.int64())])
        columns = PerspectiveTransforms.columns(
            tags=struct, legs=Column(pyarrow.list_(struct), lambda record: [], description="Legs."), n=Column(int, description="N.")
        )
        for cls in (Keyed, _Book):
            encoder = columns.encoder(cls)
            described = {"name": {"description": "The name."}, "n": {"description": "N."}} if cls is Keyed else {"n": {"description": "N."}}
            assert encoder.metadata()["columns"] == described
            Server().new_local_client().table(encoder.empty_ipc(), metadata=encoder.metadata())

    def test_a_declared_value_of_another_type_names_its_column(self):
        encoder = PerspectiveTransforms.columns(x=Column(int, lambda record: "many")).encoder(_Summarized)
        with pytest.raises(TypeError, match="Column 'x' of _Summarized does not hold its declared type"):
            encoder.encode([_Summarized()])

    def test_a_batch_that_cannot_be_encoded_is_logged_and_passed_over(self, caplog):
        broken = PerspectiveTransforms.columns(x=Column(int, lambda record: "many")).encoder(_Summarized)
        good = PspArrowEncoder(_Summarized)
        table = Server().new_local_client().table(good.empty_ipc())
        groups = {"orders": [(broken, ["bad"]), (good, ["good"])]}
        with caplog.at_level("ERROR"):
            apply_batch({"orders": [_Summarized()]}, groups, {"good": table})
        assert "Error encoding channel 'orders' for perspective tables ['bad']" in caplog.text
        assert "Column 'x' of _Summarized does not hold its declared type" in caplog.text
        assert table.size() == 1

    def test_a_model_that_holds_itself(self, caplog):
        class Tree(GatewayStruct):
            name: str = ""
            parent: "Tree | None" = None
            children: "list[Tree]" = []

        Tree.model_rebuild()
        with caplog.at_level("WARNING"):
            encoder = PspArrowEncoder(Tree)
        assert encoder.schema.names == ["id", "timestamp", "name"]
        assert "Tree.parent" in caplog.text and "Tree.children" in caplog.text
        assert "children" not in psp_schema(Tree) and psp_module.psp_metadata(Tree) == {}
        assert encoder.encode([Tree(name="a", children=[Tree(name="b")])]).column("name").to_pylist() == ["a"]

    def test_a_docstring_that_looks_like_a_signature_is_kept(self):
        class Order(GatewayStruct):
            """Order(s) sent to the market."""

        assert psp_module.psp_metadata(Order) == {"description": "Order(s) sent to the market."}

    def test_a_builtin_type_has_no_description(self):
        assert PerspectiveTransforms.batch(_BOOK_SCHEMA, _book_table).encoder(dict).metadata() == {}
        assert PerspectiveTransforms.columns(v=Column(float, lambda value: value)).encoder(float).metadata() == {}

    def test_columns_on_the_model_dump_path(self):
        class Serialized(_Summarized):
            @model_serializer(mode="wrap")
            def _bump(self, handler):
                out = handler(self)
                out["x"] = out.get("x", 0) + 1
                return out

        encoder = _SUMMARY.encoder(Serialized)
        assert encoder._attributes is None
        row = encoder.encode([Serialized(x=2, parts=_two_parts())]).to_pylist()[0]
        assert (row["x"], row["parts"]) == (3, "a RED 1 | b BLUE 2.5")

    def test_a_dict_as_a_column_per_key(self):
        class Keyed(GatewayStruct):
            name: str
            tags: dict[str, int] = {}

        tags = pyarrow.struct([("x", pyarrow.int64()), ("y", pyarrow.int64())])
        encoder = PerspectiveTransforms.columns(tags=tags).encoder(Keyed, {"id", "timestamp"})
        table = Server().new_local_client().table(encoder.empty_ipc())
        table.update(encoder.encode_ipc([Keyed(name="a", tags={"x": 1, "y": 2}), Keyed(name="b", tags={"x": 3, "z": 4}), Keyed(name="c")]))
        assert table.view().to_records() == [
            {"name": "a", "tags.x": 1, "tags.y": 2},
            {"name": "b", "tags.x": 3, "tags.y": None},
            {"name": "c", "tags.x": None, "tags.y": None},
        ]

    def test_a_column_needs_a_type_perspective_has(self):
        with pytest.raises(TypeError, match="Column 'color' is declared as .*_Color.*pyarrow.DataType"):
            PerspectiveTransforms.columns(color=_Color)

    def test_columns_of_a_class_that_is_no_model(self):
        encoder = _BOOK_COLUMNS.encoder(_Book)
        assert encoder.schema.names == ["account", "total", "legs", "n"]
        rows = encoder.encode([_Book("A", 1.5, [1.0, 2.0]), _Book(total=None), None]).to_pylist()
        assert rows == [
            {"account": "A", "total": 1.5, "legs": [1.0, 2.0], "n": 2},
            {"account": None, "total": None, "legs": [], "n": 0},
            {"account": None, "total": None, "legs": None, "n": None},
        ]
        assert encoder.metadata() == {"description": "A book of positions, of no base class."}
        table = Server().new_local_client().table(encoder.empty_ipc(), index="account", list_flatten="stringify")
        table.update(encoder.encode_ipc([_Book("A", 1.5, [1.0, 2.0])]))
        assert table.view().to_records() == [{"account": "A", "total": 1.5, "legs": "[1.0,2.0]", "n": 2}]
        assert _BOOK_COLUMNS.encoder(_Book, {"legs", "n"}).schema.names == ["account", "total"]

    def test_columns_of_a_dict(self):
        encoder = PerspectiveTransforms.columns(symbol=str, n=Column(int, lambda record: len(record))).encoder(dict)
        assert encoder.encode([{"symbol": "A", "other": 1}, {}]).to_pylist() == [{"symbol": "A", "n": 2}, {"symbol": None, "n": 0}]

    def test_a_value_of_another_type_names_its_column(self):
        with pytest.raises(TypeError, match="Column 'total' of _Book does not hold its declared type: .*double"):
            _BOOK_COLUMNS.encoder(_Book).encode([_Book("A", "much")])

    def test_a_batch_function_builds_the_table(self):
        transform = PerspectiveTransforms.batch(_BOOK_SCHEMA, _book_table)
        encoder = transform.encoder(_Book)
        assert encoder.encode([_Book("A", 1.5), _Book("B", 2.5)]).to_pylist() == [{"account": "A", "total": 1.5}, {"account": "B", "total": 2.5}]
        assert "_book_table" in encoder.describe()
        slim = transform.encoder(_Book, {"total"})
        assert slim.schema.names == ["account"]
        assert slim.encode([_Book("A", 1.5)]).to_pylist() == [{"account": "A"}]

    @pytest.mark.parametrize(
        ("schema", "build", "match"),
        [
            (
                [("account", pyarrow.string())],
                _book_table,
                "Batch of _Book was built with the schema\naccount: string\ntotal: double\nand is declared",
            ),
            (
                [("account", pyarrow.string()), ("total", pyarrow.string())],
                _book_table,
                "total: double\nand is declared with\naccount: string\ntotal: string",
            ),
            (_BOOK_SCHEMA, lambda books: _book_table(books).to_batches()[0], "was built as RecordBatch, and has to be a pyarrow.Table"),
        ],
    )
    def test_a_batch_of_another_schema_is_refused(self, schema, build, match):
        encoder = PerspectiveTransforms.batch(pyarrow.schema(schema), build).encoder(_Book)
        with pytest.raises(TypeError, match=match):
            encoder.encode([_Book("A", 1.5)])

    def test_a_batch_function_can_leave_out_an_excluded_column(self):
        slim = PerspectiveTransforms.batch(_BOOK_SCHEMA, lambda books: _book_table(books).drop_columns(["total"])).encoder(_Book, {"total"})
        assert slim.encode([_Book("A", 1.5)]).to_pylist() == [{"account": "A"}]

    def test_stringify_lists(self):
        encoder = PerspectiveTransforms.stringify_lists().encoder(_Tagged)
        assert (encoder.schema.field("tags").type, encoder.schema.field("colors").type) == (pyarrow.string(), pyarrow.string())
        rows = self._both(encoder, [_Tagged(), _Tagged(tags=["a", "b"], colors=[_Color.RED, _Color.BLUE]), _Tagged(tags=[])])
        assert [(row["tags"], row["colors"]) for row in rows] == [(None, "[]"), ("[a,b]", "[RED,BLUE]"), ("[]", "[]")]
        assert encoder.schema.field("parts").type == PspArrowEncoder(_Tagged).schema.field("parts").type
        mixed = type(
            "Mixed", (GatewayStruct,), {"__annotations__": {"words": list[str | None], "either": list[str | _Color]}, "words": [], "either": []}
        )
        joined = PerspectiveTransforms.stringify_lists().encoder(mixed, {"id", "timestamp"})
        # A null among the elements is written as one, and text and enums together are joined as the rest are.
        assert joined.encode([mixed(words=["a", None], either=["x", _Color.RED])]).to_pylist() == [{"words": "[a,null]", "either": "[x,RED]"}]
        bare = PerspectiveTransforms.stringify_lists(separator="|", front="", end="").encoder(_Tagged, {"colors"})
        assert "colors" not in bare.schema.names
        assert bare.encode([_Tagged(tags=["a", "b"])]).to_pylist()[0]["tags"] == "a|b"

    def test_stringify_lists_needs_fields_to_read(self):
        with pytest.raises(TypeError, match="stringify_lists reads the list fields of a record type, and .*_Book.* has none to read"):
            PerspectiveTransforms.stringify_lists().encoder(_Book)

    def test_the_module_takes_a_channels_transform(self):
        module = MountPerspectiveTables(
            tables={
                "summarized": TableConfig(index="id"),
                "stateful": TableConfig(limit=10),
                "books": TableConfig(index="account", list_flatten="stringify"),
                "book_list": TableConfig(limit=10),
                "slim_books": TableConfig(channel="books", limit=10, excluded_columns={"legs"}),
            }
        )
        h = GatewayTestHarness(test_channels=[_TransformedChannels.summarized])
        h.send(_TransformedChannels.summarized, _Summarized(parts=_two_parts()))
        csp.run(Gateway(modules=[h, module], channels=_TransformedChannels()).graph, starttime=datetime(2023, 1, 1), endtime=timedelta(1))

        schemas = {name: table.schema() for name, table in module._table_insts.items()}
        assert schemas["summarized"]["parts"] == schemas["stateful"]["parts"] == "string"
        assert schemas["books"] == {"account": "string", "total": "float", "legs": "string", "n": "integer"}
        assert schemas["book_list"] == {"account": "string", "total": "float"}
        assert schemas["slim_books"] == {"account": "string", "total": "float", "n": "integer"}
        assert module._table_insts["books"].metadata() == {"description": "A book of positions, of no base class."}
        assert _TransformedChannels.markers("stateful", State) and _TransformedChannels.markers("books", State) == []
        assert _TransformedChannels.markers("books", PerspectiveTransform) == [_BOOK_COLUMNS]
        assert [type(marker) for marker in _TransformedChannels.markers("stateful", (State, Stage))] == [State, Stage]
        assert _TransformedChannels.markers("not_a_channel", State) == []

        apply_batch({"books": [_Book("A", 1.5, [1.0])]}, module._channel_groups, module._table_insts)
        assert module._table_insts["books"].view().to_records() == [{"account": "A", "total": 1.5, "legs": "[1.0]", "n": 1}]
        assert module._table_insts["slim_books"].view().to_records() == [{"account": "A", "total": 1.5, "n": 1}]

    @pytest.mark.parametrize(
        ("channel", "error", "match"),
        [
            (
                "undeclared",
                TypeError,
                "Channel 'undeclared' cannot be shown in Perspective: .*_Book.* is not a pydantic model.*PerspectiveTransforms.columns",
            ),
            ("twice", ValueError, "Channel 'twice' declares 2 Perspective transforms"),
        ],
    )
    def test_the_module_refuses_a_channel_it_cannot_show(self, channel, error, match):
        module = MountPerspectiveTables(channel_selection=ChannelSelection(include=[channel]))
        gateway = Gateway(modules=[module], channels=_RefusedChannels())
        with pytest.raises(error, match=match):
            csp.run(gateway.graph, starttime=datetime(2023, 1, 1), endtime=timedelta(1))

    def test_markers_inside_the_time_series_are_refused_in_text_annotations(self):
        namespace = {"__annotations__": {"channel": "ts[Annotated[_Summarized, _SUMMARY]]", "later": "ts[NotDefinedYet]"}, "__module__": __name__}
        with pytest.raises(TypeError, match=r"Inner.channel is declared with Annotated inside ts\[\.\.\.\]"):
            type("Inner", (GatewayChannels,), {**namespace, "channel": None})

    @pytest.mark.parametrize(
        "annotation",
        [
            ts[Annotated[_Summarized, _SUMMARY]],
            ts[Annotated[_Summarized, State(keyby="id")]],
            ts[Annotated[_Summarized, Stage()]],
            ts[list[Annotated[_Summarized, _SUMMARY]]],
            dict[str, ts[Annotated[_Summarized, _SUMMARY]]],
            Annotated[ts[Annotated[_Summarized, _SUMMARY]], State(keyby="id")],
        ],
    )
    def test_markers_inside_the_time_series_are_refused(self, annotation):
        with pytest.raises(TypeError, match=r"Inner.channel is declared with Annotated inside ts\[\.\.\.\].*Annotated\[ts\[\.\.\.\], "):
            type("Inner", (GatewayChannels,), {"__annotations__": {"channel": annotation}, "channel": None})


class _Quote(GatewayStruct):
    bid: float
    ask: float


class _Quoted(GatewayStruct):
    symbol: str
    price: float
    quote: _Quote | None


class _QuotedDumped(_Quoted):
    """Read through `model_dump`: the fields it leaves unset are its own to say."""

    def _implicitly_unset(self):
        return super()._implicitly_unset()


@pytest.mark.parametrize("cls", [_Quoted, _QuotedDumped])
class TestPartialUpdates:
    @staticmethod
    def _encoder(struct):
        encoder = PspArrowEncoder(struct, {"timestamp"})
        assert (encoder._attributes is None) == (struct is _QuotedDumped)
        return encoder

    def _row(self, struct, *batches):
        encoder = self._encoder(struct)
        table = Server().new_local_client().table(encoder.empty_ipc(), index="id")
        for batch in batches:
            apply_batch({"channel": batch}, {"channel": [(encoder, ["t"])]}, {"t": table}, {"t"})
        (row,) = table.view().to_records()
        return row["symbol"], row["price"], row["quote.bid"], row["quote.ask"]

    @staticmethod
    def _full(struct):
        return struct(id="a", symbol="X", price=10.0, quote=_Quote(bid=9.0, ask=11.0))

    def test_an_indexed_row_keeps_what_a_batch_leaves_unset(self, cls):
        assert self._row(cls, [self._full(cls)], [cls.model_validate({"id": "a", "symbol": "Y"})]) == ("Y", 10.0, 9.0, 11.0)

    def test_an_explicit_none_clears_the_value(self, cls):
        cleared = cls.model_validate({"id": "a", "price": None, "quote": None})
        assert self._row(cls, [self._full(cls)], [cleared]) == ("X", None, None, None)

    def test_the_first_record_sets_the_columns_of_the_batch(self, cls):
        encoder = self._encoder(cls)
        batch = [{"id": "a", "price": 1.0}, {"id": "b", "symbol": "Y", "price": 2.0}, {"id": "c"}]
        table = encoder.encode([cls.model_validate(values) for values in batch], partial=True)
        assert table.to_pylist() == [{"id": "a", "price": 1.0}, {"id": "b", "price": 2.0}, {"id": "c", "price": None}]
        assert pyarrow.ipc.open_stream(encoder.encode_ipc([cls.model_validate(batch[0])], partial=True)).read_all().schema == table.schema

    def test_a_dropped_field_is_warned_of_once(self, cls, caplog):
        encoder = self._encoder(cls)
        same = [cls.model_validate({"id": "a", "price": 1.0}), cls.model_validate({"id": "b"})]
        dropping = [*same, cls.model_validate({"id": "c", "symbol": "Y", "quote": None})]
        with caplog.at_level("WARNING"):
            encoder.encode(same, partial=True)
            encoder.encode(dropping)
            assert not caplog.records
            encoder.encode(dropping, partial=True)
            encoder.encode(dropping, partial=True)
        (record,) = caplog.records
        assert f"{cls.__name__} dropped ['quote', 'symbol']" in record.getMessage()

    def test_the_unset_fields_of_a_struct_field_are_null(self, cls):
        partial = cls.model_validate({"id": "a", "quote": {"bid": 8.0}})
        assert self._row(cls, [self._full(cls)], [partial]) == ("X", 10.0, 8.0, None)

    def test_every_column_is_sent_unless_partial(self, cls):
        encoder = self._encoder(cls)
        (row,) = encoder.encode([cls.model_validate({"id": "a", "price": 1.0})]).to_pylist()
        assert row == {"id": "a", "symbol": None, "price": 1.0, "quote": None}
        assert encoder.encode([], partial=True).schema == encoder.schema


class TestPartialUpdateTables:
    @pytest.mark.parametrize("null_unset_fields", [False, True])
    def test_add_table_notes_the_tables_to_update_partially(self, null_unset_fields):
        module = _ModuleStub()
        module.null_unset_fields = null_unset_fields
        encoder = PspArrowEncoder(_Quoted)
        MountPerspectiveTables.add_table(module, "indexed", encoder, index="id")
        MountPerspectiveTables.add_table(module, "appended", encoder, limit=5)
        assert module._partial_tables == (set() if null_unset_fields else {"indexed"})
        module._client = Server().new_local_client()
        MountPerspectiveTables.add_table(module, "indexed", encoder)
        assert module._partial_tables == set()

    def test_a_table_that_appends_gets_every_column(self):
        encoder = PspArrowEncoder(_Quoted)
        table = Server().new_local_client().table(encoder.empty_ipc(), limit=10)
        batch = [_Quoted.model_validate({"id": "a", "symbol": "X"}), _Quoted.model_validate({"id": "a", "price": 10.0})]
        apply_batch({"channel": batch}, {"channel": [(encoder, ["t"])]}, {"t": table})
        assert [(row["symbol"], row["price"]) for row in table.view().to_records()] == [("X", None), (None, 10.0)]

    def test_a_table_that_appends_shares_the_update_of_an_indexed_one(self):
        encoder = PspArrowEncoder(_Quoted)
        client = Server().new_local_client()
        tables = {"indexed": client.table(encoder.empty_ipc(), index="id"), "appended": client.table(encoder.empty_ipc(), limit=10)}
        batches = [[_Quoted(id="a", symbol="X", price=10.0, quote=None)], [_Quoted.model_validate({"id": "a", "symbol": "Y"})]]
        for batch in batches:
            apply_batch({"channel": batch}, {"channel": [(encoder, ["indexed", "appended"])]}, tables, {"indexed"})
        assert [(row["symbol"], row["price"]) for row in tables["indexed"].view().to_records()] == [("Y", 10.0)]
        assert [(row["symbol"], row["price"]) for row in tables["appended"].view().to_records()] == [("X", 10.0), ("Y", None)]

    @pytest.mark.parametrize("null_unset_fields", [False, True])
    def test_the_module_updates_an_indexed_table(self, null_unset_fields):
        module = MountPerspectiveTables(
            tables={"include": ["index_channel"]},
            indexes={"index_channel": "id"},
            excluded_table_columns={"index_channel": {"sub": {"y"}}},
            update_interval=timedelta(seconds=0.5),
            null_unset_fields=null_unset_fields,
        )
        h = GatewayTestHarness(test_channels=[GWC.index_channel])
        h.send(GWC.index_channel, MyTestStruct(id="a", z=MyTestEnum.a, sub=MyTestSubStruct(y=[1], x=5, z=1.5)))
        h.delay(2 * module.update_interval)
        h.send(GWC.index_channel, MyTestStruct.model_validate({"id": "a", "sub": {"x": 6}}))
        h.delay(2 * module.update_interval)
        csp.run(Gateway(modules=[h, module], channels=GWC()).graph, starttime=datetime(2023, 1, 1), endtime=timedelta(5))

        view = module._server.new_local_client().open_table("index_channel").view()
        deadline = time.monotonic() + 10
        while (rows := view.to_records()) and rows[0]["sub.x"] != 6 and time.monotonic() < deadline:
            time.sleep(0.05)
        (row,) = rows
        assert (row["z"], row["sub.x"]) == (None if null_unset_fields else "a", 6)


class _JsonLeaf(GatewayStruct):
    n: float

    @field_serializer("n", when_used="json")
    def _n(self, value):
        return value * 100


class _JsonSerialized(GatewayStruct):
    price: float
    when: datetime
    day: date
    scaled: Annotated[list[float], PlainSerializer(lambda value: [item * 2 for item in value], when_used="json")] = []
    leaf: _JsonLeaf | None = None
    leaves: list[_JsonLeaf] = []

    @field_serializer("price", when_used="json")
    def _price(self, value):
        return value * 100

    @field_serializer("when", "day", when_used="json-unless-none")
    def _same(self, value):
        return value


class TestEncodeOncePerChannel:
    def test_tables_sharing_an_encoder_are_grouped(self):
        shared = PspArrowEncoder(MyTestOptionalSubStruct)
        other = PspArrowEncoder(MyTestOptionalSubStruct, {"sub_a"})
        module = MountPerspectiveTables()
        module._feed("channel", "a", shared)
        module._feed("channel", "b", shared)
        module._feed("channel", "c", other)
        assert module._channel_groups == {"channel": [(shared, ["a", "b"]), (other, ["c"])]}
        assert module._encoders == {"a": shared, "b": shared, "c": other}

    def test_each_encoder_encodes_a_batch_once(self, monkeypatch):
        from csp_gateway.server.modules.web.perspective import apply_batch

        shared = PspArrowEncoder(MyTestOptionalSubStruct)
        other = PspArrowEncoder(MyTestOptionalSubStruct, {"sub_a"})
        calls = []
        for encoder in (shared, other):
            original = encoder.encode_ipc
            monkeypatch.setattr(
                encoder, "encode_ipc", lambda items, partial, encoder=encoder, original=original: calls.append(encoder) or original(items, partial)
            )
        client = Server().new_local_client()
        tables = {name: client.table(encoder.empty_ipc(), name=name) for name, encoder in (("a", shared), ("b", shared), ("c", other))}

        apply_batch({"channel": [MyTestOptionalSubStruct(sub_a=1)]}, {"channel": [(shared, ["a", "b"]), (other, ["c"])]}, tables)

        assert calls == [shared, other]
        assert [tables[name].size() for name in ("a", "b", "c")] == [1, 1, 1]
        assert "sub_a" in tables["a"].columns()
        assert "sub_a" not in tables["c"].columns()

    def test_a_table_whose_update_fails_does_not_stop_the_others(self, caplog):
        encoder = PspArrowEncoder(MyTestOptionalSubStruct)
        client = Server().new_local_client()
        tables = {name: client.table(encoder.empty_ipc(), name=name) for name in ("a", "b", "c")}
        # Perspective refuses an update to a table that has been deleted.
        tables["a"].delete()
        groups = {"first": [(encoder, ["a", "b"])], "second": [(encoder, ["c"])]}

        with caplog.at_level("ERROR", logger="csp_gateway.server.modules.web.perspective"):
            apply_batch({"first": [MyTestOptionalSubStruct(sub_a=1)], "second": [MyTestOptionalSubStruct(sub_a=2)]}, groups, tables)

        assert [tables[name].size() for name in ("b", "c")] == [1, 1]
        (record,) = caplog.records
        assert record.getMessage() == "Error updating perspective table 'a' from channel 'first'"
        assert isinstance(record.exc_info[1], PerspectiveError)


class TestDefaultLayoutTables:
    """Which tables the generated default layout opens."""

    AVAILABLE = ["alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf"]

    @staticmethod
    def _module(**kwargs) -> MountPerspectiveTables:
        return MountPerspectiveTables(**kwargs)

    def test_caps_at_five_in_name_order_by_default(self):
        module = self._module()
        assert module._select_default_layout_tables(self.AVAILABLE) == ["alpha", "bravo", "charlie", "delta", "echo"]

    def test_max_is_configurable(self):
        module = self._module(default_layout_max_tables=2)
        assert module._select_default_layout_tables(self.AVAILABLE) == ["alpha", "bravo"]

    def test_explicit_tables_win_and_keep_their_order(self):
        module = self._module(default_layout_tables=["golf", "alpha"], default_layout_max_tables=1)
        assert module._select_default_layout_tables(self.AVAILABLE) == ["golf", "alpha"]

    def test_unknown_table_names_are_dropped(self):
        module = self._module(default_layout_tables=["golf", "not_a_table"])
        assert module._select_default_layout_tables(self.AVAILABLE) == ["golf"]


class _OddFields(GatewayStruct):
    weights: dict[str, int] | None = None
    choice: Literal["a", "b"] = "a"
    either: int | float = 0
    grid: list[list[int]] | None = None
    bare: list = []
    pair: tuple[int, ...] = ()


class _HoldsOptionalLeaf(GatewayStruct):
    x: int = 0
    leaf: _Leaf | None = None


class _ModelSerialized(GatewayStruct):
    x: int = 0

    @model_serializer(mode="wrap")
    def _bump(self, handler):
        out = handler(self)
        out["x"] = out.get("x", 0) + 1
        return out


class _PlainLeaf(BaseModel):
    n: int = 0


class _PlainPair(BaseModel):
    a: _PlainLeaf = _PlainLeaf()
    b: _PlainLeaf = _PlainLeaf()
    many: list[_PlainLeaf] = []


class TestEncoderEdgeCases:
    @staticmethod
    def _both(encoder, records):
        fast, dumped = encoder.encode(records).to_pylist(), encoder._encode_dumped(records).to_pylist()
        assert fast == dumped
        return fast

    def test_fields_without_a_column_type_are_dropped(self):
        schema = psp_schema(_OddFields)
        assert not {"choice", "either", "grid"} & set(schema)
        assert schema["weights"] is str and schema["bare"] is str and schema["pair"] is int
        encoder = PspArrowEncoder(_OddFields)
        assert encoder.schema.field("weights").type == pyarrow.map_(pyarrow.string(), pyarrow.int64())
        assert encoder.schema.field("bare").type == pyarrow.list_(pyarrow.string())
        rows = self._both(encoder, [_OddFields(weights={"a": 1}, bare=["x"], pair=(1, 2)), _OddFields()])
        assert (rows[0]["weights"], rows[0]["bare"], rows[0]["pair"]) == ([("a", 1)], ["x"], [1, 2])
        assert (rows[1]["weights"], rows[1]["bare"], rows[1]["pair"]) == (None, [], [])

    def test_lists_of_optional_and_mixed_elements(self):
        class Lists(GatewayStruct):
            words: list[str | None] = []
            maybe: list[str | None] | None = None
            mixed: list[str | _Color] = []
            leaves: list[_Leaf | None] = []
            frozen: frozenset[str] = frozenset()
            either: list[int | str] = []

        encoder = PspArrowEncoder(Lists, {"id": True, "timestamp": True, "leaves": {"id", "timestamp", "when"}})
        # A list of a union that is not text and enums has no column, as a field of one has none.
        assert encoder.schema.names == ["words", "maybe", "mixed", "leaves", "frozen"]
        records = [
            Lists(words=["a", None], maybe=[None, "b"], mixed=["x", _Color.RED], leaves=[_Leaf(n=1), None], frozen=frozenset({"f"})),
            Lists(),
        ]
        rows = self._both(encoder, records)
        assert rows[0] == {"words": ["a", None], "maybe": [None, "b"], "mixed": ["x", "RED"], "leaves": [{"n": 1}, None], "frozen": ["f"]}
        assert rows[1] == {"words": [], "maybe": None, "mixed": [], "leaves": [], "frozen": []}

    def test_optional_lists_keep_the_column_of_their_element(self):
        class Required(GatewayStruct):
            legs: list[dict[str, int]]
            tags: list[Literal["x", "y"]] | None = None
            frozen: frozenset[str] | None = None
            pair: tuple[int, ...] | None = None

        encoder = PspArrowEncoder(Required, {"id", "timestamp"})
        assert encoder.schema.names == ["legs", "tags", "frozen", "pair"]
        rows = self._both(encoder, [Required(legs=[{"k": 1}], tags=["x"], frozen=frozenset({"f"}), pair=(1, 2)), Required()])
        assert rows == [
            {"legs": ['{"k":1}'], "tags": ["x"], "frozen": ["f"], "pair": [1, 2]},
            {"legs": None, "tags": None, "frozen": None, "pair": None},
        ]

    def test_a_none_among_the_records_is_a_row_of_nulls_on_both_paths(self):
        for cls, record in ((_Leaf, _Leaf(n=1)), (_ModelSerialized, _ModelSerialized(x=1))):
            encoder = PspArrowEncoder(cls, {"id", "timestamp", "when"})
            records = [None, record, None]
            assert (encoder._attributes is None) is (cls is _ModelSerialized)
            rows = encoder.encode(records).to_pylist()
            assert rows[0] == rows[2] == dict.fromkeys(encoder.schema.names) and rows[1] != rows[0]
            assert encoder._encode_dumped(records).to_pylist() == rows
            # A partial batch takes the fields set by the first record there is.
            assert encoder.encode(records, partial=True).num_rows == 3

    def test_list_element_type_defaults_to_text(self):
        assert psp_module._list_element_type(_OddFields, "bare") is str
        assert psp_module._list_element_type(_OddFields, "not_a_field") is str

    def test_enum_values_that_are_not_members_become_names_or_text(self, caplog):
        name = psp_module._enum_name(_CspColor)
        assert name(_CspColor.BLUE) == "BLUE"
        assert name(2) == "BLUE"
        with caplog.at_level("WARNING"):
            assert name(7) == "7"
        assert "7 is not a _CspColor" in caplog.text
        assert name("RED") == "RED"

    def test_fixers_take_arrays_other_sequences_and_missing_structs(self):
        assert psp_module._list_fixer(None)(np.array([1, 2])) == [1, 2]
        assert psp_module._list_fixer(str)((1, None)) == ["1", None]
        assert psp_module._struct_fixer({"x": str})(None) is None

    def test_struct_with_every_column_excluded(self):
        encoder = PspArrowEncoder(_HoldsOptionalLeaf, {"leaf": {"id", "timestamp", "n", "when"}})
        assert encoder.schema.field("leaf").type == pyarrow.struct([])
        assert encoder._attributes is not None
        rows = self._both(encoder, [_HoldsOptionalLeaf(x=1, leaf=_Leaf(n=1)), _HoldsOptionalLeaf(x=2)])
        assert [(row["x"], row["leaf"]) for row in rows] == [(1, {}), (2, None)]

    def test_models_that_are_not_gateway_structs(self):
        assert psp_schema(_PlainPair) == {"a.n": int, "b.n": int, "many.n": int}
        encoder = PspArrowEncoder(_PlainPair)
        assert _PlainPair.__pydantic_core_schema__["type"] == "definitions"
        assert encoder._attributes is not None
        rows = self._both(encoder, [_PlainPair(a=_PlainLeaf(n=1), many=[_PlainLeaf(n=2)])])
        assert rows == [{"a": {"n": 1}, "b": {"n": 0}, "many": [{"n": 2}]}]


class _Venue(GatewayStruct):
    """Where an order trades."""

    name: str = Field(description="The venue's **MIC** code.")
    fee: float


class _Described(GatewayStruct):
    """One row per order.

    Updated as fills arrive.
    """

    symbol: str = Field(description="Ticker.")
    price: float = Field(gt=0, description="Limit price in USD.")
    size: int
    venue: _Venue
    venues: list[_Venue] = []


class _Undescribed(GatewayStruct):
    x: int


class _PlainDescribed(BaseModel):
    """A plain model."""

    n: int = Field(0, description="A count.")


class _DescribedChannels(GatewayChannels):
    orders: ts[_Described] = Field(None, description="Orders sent to the market.")
    fills: ts[_Described] = None


class TestTableMetadata:
    COLUMNS = {
        "symbol": {"description": "Ticker."},
        "price": {"description": "Limit price in USD."},
        "venue.name": {"description": "The venue's **MIC** code."},
        "venues.name": {"description": "The venue's **MIC** code."},
    }

    def test_a_struct_type_is_described_by_its_docstring_and_fields(self):
        assert psp_module.psp_metadata(_Described) == {"description": "One row per order.\n\nUpdated as fills arrive.", "columns": self.COLUMNS}
        assert psp_module.psp_metadata(_PlainDescribed) == {"description": "A plain model.", "columns": {"n": {"description": "A count."}}}

    def test_a_struct_type_that_says_nothing_has_no_metadata(self):
        assert psp_module.psp_metadata(_Undescribed) == {}

    @pytest.mark.parametrize(("excluded", "dropped"), [({"price"}, {"price"}), ({"venue": {"name"}}, {"venue.name"}), ({"venues"}, {"venues.name"})])
    def test_excluded_columns_are_not_described(self, excluded, dropped):
        assert psp_module.psp_metadata(_Described, excluded)["columns"] == {
            name: column for name, column in self.COLUMNS.items() if name not in dropped
        }

    def _table(self, encoder, metadata, **options):
        module = _ModuleStub()
        MountPerspectiveTables.add_table(module, "t", encoder, metadata=metadata, **options)
        return module._table_insts["t"]

    def test_the_table_has_the_metadata(self):
        table = self._table(PspArrowEncoder(_Described), psp_module.psp_metadata(_Described))
        assert table.metadata() == psp_module.psp_metadata(_Described)
        assert self._table(PspArrowEncoder(_Described), None).metadata() == {}
        assert self._table({"a": "integer"}, {"description": "Plain."}).metadata() == {"description": "Plain."}

    def test_a_description_of_a_column_the_table_does_not_have_is_left_out(self):
        metadata = psp_module.psp_metadata(_Described)
        with pytest.raises(PerspectiveError, match='has no column "price"'):
            Server().new_local_client().table(PspArrowEncoder(_Described, {"price"}).empty_ipc(), metadata=metadata)
        table = self._table(PspArrowEncoder(_Described, {"price"}), metadata)
        assert table.metadata() == psp_module.psp_metadata(_Described, {"price"})
        # A list of structs is one text column when stringified, with no columns inside it to describe.
        stringified = self._table(PspArrowEncoder(_Described), metadata, list_flatten="stringify")
        assert "venues.name" not in stringified.metadata()["columns"] and "venue.name" in stringified.metadata()["columns"]
        assert stringified.get_client().get_hosted_table_names() == ["t"]

    def test_a_declared_column_can_be_described(self):
        transform = PerspectiveTransforms.columns(size=Column(str, lambda record: f"{record.size:,}", description="Shares, formatted."))
        metadata = MountPerspectiveTables._table_metadata(_DescribedChannels(), "fills", transform.encoder(_Described))
        assert metadata["columns"] == {**self.COLUMNS, "size": {"description": "Shares, formatted."}}
        assert self._table(transform.encoder(_Described), metadata).metadata() == metadata
        assert MountPerspectiveTables._table_metadata(_DescribedChannels(), "fills", PspArrowEncoder(_PlainDescribed)) == psp_module.psp_metadata(
            _PlainDescribed
        )

    def test_the_module_describes_its_tables(self):
        module = MountPerspectiveTables(
            tables={
                "orders": TableConfig(limit=10),
                "fills": TableConfig(limit=10, excluded_columns={"price"}),
                "last_fill": TableConfig(channel="fills", limit=1),
                "fills_by_venue": TableConfig(channel="fills", limit=10, excluded_columns={"symbol"}),
            },
            server_views={"by_symbol": {"table": "orders", "group_by": ["symbol"]}},
        )
        h = GatewayTestHarness(test_channels=[_DescribedChannels.orders, _DescribedChannels.fills])
        record = _Described(symbol="X", price=1.0, size=1, venue=_Venue(name="NYSE", fee=0.1))
        h.send(_DescribedChannels.orders, record)
        h.send(_DescribedChannels.fills, record)
        csp.run(Gateway(modules=[h, module], channels=_DescribedChannels()).graph, starttime=datetime(2023, 1, 1), endtime=timedelta(1))

        metadata = {name: table.metadata() for name, table in module._table_insts.items()}
        assert metadata["orders"] == {"description": "Orders sent to the market.", "columns": self.COLUMNS}
        assert metadata["fills"] == metadata["last_fill"] == psp_module.psp_metadata(_Described, {"price"})
        assert metadata["fills_by_venue"] == psp_module.psp_metadata(_Described, {"symbol"})
        assert metadata["by_symbol"] == {"columns": self.COLUMNS}


class TestTableLog:
    @pytest.mark.parametrize(
        ("cls", "described"),
        [
            (_Described, "arrow encoder, ("),
            (_Serialized, "arrow encoder, (2 of 3 native); columns through model_dump: x"),
            (_JsonSerialized, "records through model_dump: price, when, day, scaled"),
            (_ModelSerialized, "slow path, every record through model_dump"),
        ],
    )
    def test_an_encoder_says_which_path_its_records_take(self, cls, described):
        if psp_module._psp_native is None:
            described = described.replace("2 of 3", "0 of 3")
        assert described in PspArrowEncoder(cls).describe()

    def test_the_module_logs_each_table(self, caplog):
        module = MountPerspectiveTables(
            tables={
                "orders": TableConfig(index="id", excluded_columns={"venues"}),
                "fills": TableConfig(limit=10, architecture="server"),
                "last_fill": TableConfig(channel="fills"),
            },
            server_views={"by_symbol": {"table": "orders", "group_by": ["symbol"]}},
        )
        h = GatewayTestHarness(test_channels=[_DescribedChannels.orders, _DescribedChannels.fills])
        with caplog.at_level("INFO", logger="csp_gateway.server.modules.web.perspective"):
            csp.run(Gateway(modules=[h, module], channels=_DescribedChannels()).graph, starttime=datetime(2023, 1, 1), endtime=timedelta(1))

        logged = {message.split(":")[0]: message for message in caplog.messages if message.startswith("Perspective table")}
        path = PspArrowEncoder(_Described).describe().split(" (")[0]
        assert (
            f"from channel 'orders': client-server architecture; _Described on the {path}"
            in logged["Perspective table 'orders' from channel 'orders'"]
        )
        assert f"server architecture; _Described on the {path}" in logged["Perspective table 'fills' from channel 'fills'"]
        assert "client-server architecture; _Described" in logged["Perspective table 'last_fill' from channel 'fills'"]
        assert logged["Perspective table 'by_symbol' from a view of table 'orders'"].endswith("client-server architecture")


class TestModuleEdgeCases:
    def test_add_table_takes_a_perspective_schema(self):
        module = _ModuleStub()
        MountPerspectiveTables.add_table(module, "plain", {"a": "integer", "b": "string"}, index="a")
        table = module._table_insts["plain"]
        assert table.schema() == {"a": "integer", "b": "string"}
        assert table.get_index() == "a"

    def test_dict_basket_channel_without_keys_has_no_row_type(self):
        channels = SimpleNamespace(get_channel=lambda *args: {})
        with pytest.raises(ValueError, match="No keys defined for dict basket channel empty_basket"):
            MountPerspectiveTables()._source(channels, "empty_basket")

    def test_additional_table_with_its_own_exclusions(self):
        from csp_gateway.server.modules.web.perspective import AdditionalTableConfig

        module = MountPerspectiveTables(
            tables={"include": ["test_channel"]},
            additional_tables={"test_channel_slim": AdditionalTableConfig(channel="test_channel", excluded_columns={"sub"})},
            update_interval=timedelta(seconds=0.5),
        )
        h = GatewayTestHarness(test_channels=[GWC.test_channel])
        now = datetime.now(UTC).replace(tzinfo=UTC)
        h.send(GWC.test_channel, MyTestStruct(sub=MyTestSubStruct(y=[1], timestamp=now), timestamp=now))
        h.assert_ticked(GWC.test_channel, 1)
        h.delay(2 * module.update_interval)
        gateway = Gateway(modules=[h, module], channels=GWC())
        csp.run(gateway.graph, starttime=datetime(2023, 1, 1), endtime=timedelta(5))

        client = module._server.new_local_client()
        full, slim = client.open_table("test_channel"), client.open_table("test_channel_slim")
        assert "sub.x" in full.columns()
        assert not [column for column in slim.columns() if column.startswith("sub")]
        assert full.size() == slim.size() == 1


class _Scalars(GatewayStruct):
    """One of every column kind `_psp_native` reads, and a struct of them."""

    f: float
    i: int
    flag: bool
    s: str
    color: _Color
    csp_color: _CspColor
    when: datetime
    day: date
    leaf: _Leaf | None = None
    leaves: list[_Leaf] = []


def _scalar_records():
    east = timezone(timedelta(hours=5, minutes=30))
    leaf = _Leaf(n=7, when=datetime(2026, 11, 16, 12, 0, 0, 1, tzinfo=east))
    return [
        _Scalars(
            f=1.5,
            i=-(2**40),
            flag=True,
            s="héllo",
            color=_Color.RED,
            csp_color=_CspColor.BLUE,
            when=datetime(1969, 12, 31, 23, 59, 59, 999999),
            day=date(1900, 1, 1),
            leaf=leaf,
            leaves=[leaf, _Leaf()],
        ),
        # Every field unset, then explicit Nones and empties.
        _Scalars(),
        _Scalars(f=None, s="", flag=False, when=datetime(2026, 11, 16, tzinfo=UTC), day=date(2026, 2, 28), leaf=None),
        _Scalars(f=float("inf"), i=2**63 - 1, s="x" * 5000, when=datetime(2026, 11, 16, tzinfo=timezone(timedelta(hours=-8)))),
    ]


@pytest.mark.skipif(psp_module._psp_native is None, reason="the csp_gateway.csp_gateway extension is not built")
class TestNativeColumns:
    """`_psp_native` gives the columns pyarrow builds from the same attributes."""

    @staticmethod
    def _outcome(encoder, records):
        try:
            return encoder.encode(records).to_pylist()
        except Exception as error:  # noqa: BLE001 -- the two paths are to fail alike, too
            return type(error)

    @pytest.mark.parametrize("cls,records", [(_Scalars, _scalar_records), (_Wide, _wide_records)])
    def test_native_columns_match_pyarrow(self, cls, records, monkeypatch):
        native = PspArrowEncoder(cls)
        monkeypatch.setattr(psp_module, "_psp_native", None)
        pure = PspArrowEncoder(cls)
        assert {column[0] for column in native._attributes._native} >= {"id", "timestamp", "i", "f", "s", "flag", "color", "csp_color"}
        assert pure._attributes._native == ()
        items = records()
        assert native.encode(items).equals(pure.encode(items))
        assert native.encode(items).to_pylist() == native._encode_dumped(items).to_pylist()

    @pytest.mark.parametrize("cls,records", [(_Scalars, _scalar_records), (_Wide, _wide_records)])
    def test_an_offset_is_kept_where_pyarrow_is_told_to_ignore_it(self, cls, records, monkeypatch):
        """Libraries set PYARROW_IGNORE_TIMEZONE for the whole process as they are imported, as pandera does."""
        native = PspArrowEncoder(cls)
        items = records()
        expected = native.encode(items)
        monkeypatch.setenv("PYARROW_IGNORE_TIMEZONE", "1")
        monkeypatch.setattr(psp_module, "_psp_native", None)
        pure = PspArrowEncoder(cls)
        assert pure.encode(items).equals(expected)
        assert pure._encode_dumped(items).to_pylist() == expected.to_pylist()
        when = datetime(2026, 11, 16, tzinfo=timezone(timedelta(hours=-8)))
        assert PspArrowEncoder(_Leaf, {"id", "timestamp"}).encode([_Leaf(when=when)]).column("when").to_pylist() == [
            datetime(2026, 11, 16, 8, tzinfo=UTC)
        ]

    def test_an_offset_is_kept_in_what_holds_a_datetime(self, monkeypatch):
        class Held(GatewayStruct):
            name: str = ""
            by_key: dict[str, datetime] = {}

            @model_serializer(mode="wrap")
            def _as_is(self, handler):
                return handler(self)

        class Plain(GatewayStruct):
            name: str = ""
            by_key: dict[str, datetime] = {}

        west = datetime(2026, 6, 1, 12, tzinfo=timezone(timedelta(hours=-8)))
        moment = datetime(2026, 6, 1, 20, tzinfo=UTC)
        stamp = pyarrow.timestamp("us", tz="UTC")
        declared = PerspectiveTransforms.columns(
            at=Column(datetime, lambda record: west),
            many=Column(pyarrow.list_(stamp), lambda record: [west]),
            inside=Column(pyarrow.struct([("t", stamp)]), lambda record: {"t": west}),
        )
        monkeypatch.setenv("PYARROW_IGNORE_TIMEZONE", "1")
        monkeypatch.setattr(psp_module, "_psp_native", None)
        for cls in (Plain, Held):
            encoder = declared.encoder(cls, {"id", "timestamp"})
            assert (encoder._attributes is None) is (cls is Held)
            (row,) = encoder.encode([cls(name="a", by_key={"k": west})]).to_pylist()
            assert row == {"name": "a", "by_key": [("k", moment)], "at": moment, "many": [moment], "inside": {"t": moment}}

    def test_a_datetime_at_the_edge_of_its_range_is_still_encoded(self, monkeypatch):
        monkeypatch.setattr(psp_module, "_psp_native", None)
        edge = datetime.max.replace(tzinfo=timezone(timedelta(hours=-1)))
        encoder = PspArrowEncoder(_Leaf, {"id", "timestamp", "n"})
        assert encoder.encode([_Leaf(when=datetime(2026, 1, 1)), _Leaf(when=edge)]).num_rows == 2

    def test_a_value_set_but_not_in_the_fields_set_is_null(self):
        record = _Scalars(f=1.5, s="a")
        record.__pydantic_fields_set__.discard("f")
        encoder = PspArrowEncoder(_Scalars)
        (row,) = encoder.encode([record]).to_pylist()
        assert (row["f"], row["s"]) == (None, "a")
        assert [row] == encoder._encode_dumped([record]).to_pylist()

    @pytest.mark.parametrize(
        "field,value",
        [
            ("f", 1),
            ("f", np.float64(2.5)),
            ("i", True),
            ("i", 2**70),
            ("i", np.int64(3)),
            ("flag", 1),
            ("s", _CspColor.RED),
            ("s", "\ud800"),
            ("color", "RED"),
            ("color", 1),
            ("when", date(2026, 1, 1)),
            ("when", np.datetime64("2026-01-01T00:00:00")),
            ("day", datetime(2026, 1, 1, 12)),
        ],
    )
    def test_values_not_of_the_column_type_are_left_to_pyarrow(self, field, value, monkeypatch):
        records = [_Scalars(f=1.5, i=1, s="a"), _Scalars.model_construct(**{field: value})]
        native = PspArrowEncoder(_Scalars)
        monkeypatch.setattr(psp_module, "_psp_native", None)
        pure = PspArrowEncoder(_Scalars)
        assert self._outcome(native, records) == self._outcome(pure, records)


class TestChunkedBatches:
    def test_a_large_batch_is_encoded_in_chunks(self, monkeypatch):
        monkeypatch.setattr(psp_module, "_ENCODE_CHUNK", 2)
        encoder = PspArrowEncoder(_Scalars)
        records = _scalar_records() + _scalar_records()[:1]
        table = encoder.encode(records)
        assert table.num_rows == 5
        assert {column.num_chunks for column in table.columns} == {3}
        assert table.to_pylist() == encoder._encode_dumped(records).to_pylist()
        # Lists explode into rows, which the count below is to be free of.
        flat = PspArrowEncoder(_Scalars, {"leaves"})
        perspective_table = Server().new_local_client().table(flat.empty_ipc())
        perspective_table.update(flat.encode_ipc(records))
        assert perspective_table.size() == 5

    def test_a_partial_batch_drops_the_same_columns_from_every_chunk(self, monkeypatch):
        monkeypatch.setattr(psp_module, "_ENCODE_CHUNK", 1)
        encoder = PspArrowEncoder(_Scalars, {"timestamp"})
        records = [_Scalars(id="a", f=1.0), _Scalars(id="b", f=2.0, s="dropped")]
        table = encoder.encode(records, partial=True)
        assert table.column_names == ["id", "f", "leaf", "leaves"]
        assert table.column("f").to_pylist() == [1.0, 2.0]
