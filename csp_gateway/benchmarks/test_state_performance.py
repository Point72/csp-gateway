from datetime import UTC, datetime
from enum import Enum

import pytest

from csp_gateway import Filter, FilterCondition, GatewayStruct, Query, State, StateType
from csp_gateway.server.gateway.csp import state as state_module

_BUFFER_THRESHOLD = 10000
_BUFFER_SIZES = [
    _BUFFER_THRESHOLD // 10,
    _BUFFER_THRESHOLD - 1,
    _BUFFER_THRESHOLD,
    _BUFFER_THRESHOLD + 1,
    pytest.param(_BUFFER_THRESHOLD * 10, marks=pytest.mark.slow),
]
_FILTER = Filter(attr="a", by=FilterCondition(value=_BUFFER_THRESHOLD // 10, where="<="))
_QUERY = Query(filters=[_FILTER, _FILTER])


class _Enum(Enum):
    A = 1
    B = 2
    C = 3


class _SubRecord(GatewayStruct):
    suba: int = 1
    subb: str = "b"
    subc: datetime = datetime.now(UTC)
    subd: str
    sube: dict[str, str]
    subf: _Enum = _Enum.A


class _Record(GatewayStruct):
    a: int = 0
    b: str
    c: datetime = datetime.now(UTC)
    d: str = ""
    e: dict[str, str] = {"A": "hhello", "B": "bbye"}
    f: _Enum = _Enum.A
    h: list[int] = [1, 2, 4]
    i: list = [1, 2, 4]
    j: dict = {"a": "b"}
    g: _SubRecord = _SubRecord()


def _insert(state, count, distinct_keys=None):
    for i in range(count):
        key = i if distinct_keys is None else i % distinct_keys
        state.insert(_Record(a=key, b=f"{i}", f=_Enum.A, h=[i, i, i], j={i: i}, g=_SubRecord(suba=i + 1, subb=f"{i + 1}")))


@pytest.fixture(params=[StateType.NATIVE, StateType.DUCKDB, StateType.DEFAULT], ids=lambda state_type: state_type.name.lower())
def state_type(request, monkeypatch):
    if request.param == StateType.NATIVE and state_module._store_native is None:
        pytest.skip("the native state store is not built")
    monkeypatch.setattr(state_module, "_USE_NATIVE_STATE", request.param == StateType.NATIVE)
    monkeypatch.setattr(state_module, "_USE_DUCKDB_STATE", request.param != StateType.DEFAULT)
    monkeypatch.setattr(state_module, "_DUCKDB_BUFFER_THRESHOLD_CURRENT", _BUFFER_THRESHOLD)
    return request.param


@pytest.fixture(params=_BUFFER_SIZES)
def records(request):
    return request.param


@pytest.fixture
def populated(state_type, records):
    def create():
        state = State[_Record](keyby="a")
        _insert(state, records)
        assert state.state_type() == state_type
        return state

    return create


@pytest.mark.benchmark(group="state-create")
def test_state_create(benchmark, state_type):
    benchmark(lambda: State[_Record](keyby="a"))


@pytest.mark.benchmark(group="state-insert")
def test_state_insert(benchmark, state_type, records):
    benchmark.pedantic(_insert, setup=lambda: ((State[_Record](), records), {}), rounds=3, warmup_rounds=1, iterations=1)


@pytest.mark.benchmark(group="state-insert-keyby")
def test_state_insert_keyby(benchmark, state_type, records):
    benchmark.pedantic(_insert, setup=lambda: ((State[_Record](keyby="a"), records, 100), {}), rounds=3, warmup_rounds=1, iterations=1)


@pytest.mark.parametrize("query", [None, _QUERY], ids=["all", "filter"])
@pytest.mark.benchmark(group="state-first-query")
def test_state_first_query(benchmark, populated, query):
    benchmark.pedantic(lambda state: state.query(query), setup=lambda: ((populated(),), {}), rounds=3, warmup_rounds=1, iterations=1)


@pytest.mark.parametrize("query", [None, _QUERY], ids=["all", "filter"])
@pytest.mark.benchmark(group="state-repeat-query")
def test_state_repeat_query(benchmark, populated, query):
    benchmark(populated().query, query)
