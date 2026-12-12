import abc
import collections
import datetime
import logging
import math
import os
import threading
import time
import types
import typing
from collections import deque
from enum import Enum as PyEnum
from functools import lru_cache
from pprint import pformat
from typing import Any

import csp
import duckdb
import duckdb.sqltypes
import meteorjson
import numpy
import pyarrow
from atomic_counter import Counter
from ccflow.enums import BaseEnum as CoreBaseEnum, Enum as CoreEnum
from csp import ts
from pydantic import BaseModel
from typing_extensions import override

from csp_gateway.utils.struct import base as _base
from csp_gateway.utils.struct._watch import register, unregister, unwatch, watch
from csp_gateway.utils.struct.base import _PRESERVE_TZ, GatewayStruct, _is_plain_timestamp
from csp_gateway.utils.struct.psp import model_metadata

try:
    from ....csp_gateway import rows as _rows_native, store as _store_native
except ImportError:  # states encode every record on every query and are DuckDBState where the Rust extension is not built.
    _rows_native = _store_native = None

if typing.TYPE_CHECKING:
    from csp_gateway.utils import Query

_DUCKDB_BUFFER_THRESHOLD_ORIGINAL = 1000000
_DUCKDB_BUFFER_THRESHOLD_CURRENT = _DUCKDB_BUFFER_THRESHOLD_ORIGINAL
_USE_DUCKDB_STATE = True
# Whether REST queries of a state reuse the JSON of each record until it is replaced or a field of it (or of a model
# in it) is assigned; other changes in place (inside a list or dict field, say) keep the JSON first served
_USE_ROW_CACHE = True
# Whether states DuckDBState would back are backed by NativeState where the extension can
_USE_NATIVE_STATE = True
# Whether a background thread encodes the rows of the NativeStates of running gateways ahead of their REST queries
_USE_WARM_UP = True
# Rows the warm-up encodes per step at most and looks up per step, the seconds it lets go of the GIL between steps at
# least, and the seconds a step aims to hold it for
_WARM_BATCH = 256
_WARM_SCAN = 8_192
_WARM_PAUSE = 0.001
_WARM_STEP = 0.002
# Seconds between warm-up passes over a state with records inserted or changed since its last
_WARM_IDLE = 1.0
# The states being warmed, and the thread warming them, once the process serves states over REST
_warm_states = set()
_warm_condition = threading.Condition()
_warm_thread = None
_serving = False

# DuckDB sizes its worker-thread pool to the host core count by default, spawning (threads - 1)
# background workers per database instance. To keep the worker count from scaling with the number of
# Struct channels (and with the host core count), every DuckDBState shares a single process-wide DuckDB
# instance -- each state operates on its own cursor -- so the pool is created once and its size is a
# single global knob. The default caps the pool at 4 threads: bounded on large hosts, while still
# allowing some intra-query parallelism. Tune it with modify_duckdb_threads.
# See https://github.com/Point72/csp-gateway/issues/292
_DUCKDB_THREADS_ORIGINAL = min(os.cpu_count() or 1, 4)
_DUCKDB_THREADS_CURRENT = _DUCKDB_THREADS_ORIGINAL
# The shared DuckDB database instance, lazily created on first use. All DuckDBState objects operate on
# cursors of this instance so that they share one TaskScheduler / worker-thread pool.
_DUCKDB_SHARED_CONNECTION = None
_DUCKDB_SHARED_CONNECTION_LOCK = threading.Lock()

log = logging.getLogger(__name__)

__all__ = [
    "DefaultState",
    "DuckDBState",
    "NativeState",
    "State",
    "StateType",
    "build_track_state_node",
    "disable_duckdb_state",
    "disable_native_state",
    "disable_state_row_cache",
    "disable_state_warm_up",
    "enable_duckdb_state",
    "enable_native_state",
    "enable_state_row_cache",
    "enable_state_warm_up",
    "modify_buffer_threshold",
    "modify_duckdb_threads",
    "restore_buffer_threshold",
    "restore_duckdb_threads",
]


# NOTE: Consider using a singleton class for configuration settings for DuckDB
def modify_buffer_threshold(new_threshold: int) -> None:
    """Set DuckDB buffer threshold to a new value"""

    global _DUCKDB_BUFFER_THRESHOLD_CURRENT
    if new_threshold < 0:
        raise ValueError("Threshold should be a non-negative number")
    _DUCKDB_BUFFER_THRESHOLD_CURRENT = new_threshold


def restore_buffer_threshold() -> None:
    """Reset DuckDB buffer threshold to original value"""

    global _DUCKDB_BUFFER_THRESHOLD_CURRENT
    _DUCKDB_BUFFER_THRESHOLD_CURRENT = _DUCKDB_BUFFER_THRESHOLD_ORIGINAL


def _get_duckdb_cursor() -> "duckdb.DuckDBPyConnection":
    """Return a cursor on the process-wide shared DuckDB instance.

    A single database instance is shared across all DuckDBState objects so that DuckDB's TaskScheduler
    (and therefore its worker-thread pool) is created once for the whole process rather than once per
    Struct channel. Each state uses its own cursor, which has an independent result context and so can
    be used safely from that state's own threads -- sharing a single connection object instead raises
    "Attempting to execute an unsuccessful or closed pending query result" under concurrent access.
    """

    global _DUCKDB_SHARED_CONNECTION
    with _DUCKDB_SHARED_CONNECTION_LOCK:
        if _DUCKDB_SHARED_CONNECTION is None:
            _DUCKDB_SHARED_CONNECTION = duckdb.connect(config={"threads": _DUCKDB_THREADS_CURRENT})
        return _DUCKDB_SHARED_CONNECTION.cursor()


def modify_duckdb_threads(new_threads: int) -> None:
    """Set the size of the shared DuckDB worker-thread pool.

    DuckDB spawns ``new_threads - 1`` background worker threads for the whole process (all state
    tables share one pool), so this is a single global knob independent of the host core count and the
    number of state channels. Takes effect immediately, including on an already-created shared instance.
    """

    global _DUCKDB_THREADS_CURRENT
    if new_threads < 1:
        raise ValueError("Number of threads should be a positive integer")
    with _DUCKDB_SHARED_CONNECTION_LOCK:
        _DUCKDB_THREADS_CURRENT = new_threads
        if _DUCKDB_SHARED_CONNECTION is not None:
            _DUCKDB_SHARED_CONNECTION.execute(f"SET threads={new_threads}")


def restore_duckdb_threads() -> None:
    """Reset the shared DuckDB worker-thread pool size to the original value"""

    modify_duckdb_threads(_DUCKDB_THREADS_ORIGINAL)


def enable_duckdb_state() -> None:
    """Enable using DuckDBState as State class specialization"""

    global _USE_DUCKDB_STATE
    _USE_DUCKDB_STATE = True


def disable_duckdb_state() -> None:
    """Disable using DuckDBState as State class specialization"""

    global _USE_DUCKDB_STATE
    _USE_DUCKDB_STATE = False


def enable_native_state() -> None:
    """Back states that DuckDBState would back with NativeState, where the Rust extension is built and supports them"""

    global _USE_NATIVE_STATE
    _USE_NATIVE_STATE = True


def disable_native_state() -> None:
    """Back states with DuckDBState (or DefaultState), as without the Rust extension"""

    global _USE_NATIVE_STATE
    _USE_NATIVE_STATE = False


def enable_state_row_cache() -> None:
    """Let REST queries of a state reuse the JSON of records that have not been replaced since they were last served"""

    global _USE_ROW_CACHE
    _USE_ROW_CACHE = True


def disable_state_row_cache() -> None:
    """Encode every record on every REST query of a state, for records changed in place without ticking again"""

    global _USE_ROW_CACHE
    _USE_ROW_CACHE = False


def enable_state_warm_up() -> None:
    """Encode the rows of the states of gateways started from now on in the background, ahead of their REST queries"""

    global _USE_WARM_UP
    _USE_WARM_UP = True


def disable_state_warm_up() -> None:
    """Encode the rows of states only for the REST queries that ask for them"""

    global _USE_WARM_UP
    _USE_WARM_UP = False


def _start_warm_up(state: Any) -> None:
    """Warm the rows of ``state`` from the warm-up thread until ``_stop_warm_up``, where the warm-up and the row cache are on
    and once the process serves states over REST."""
    if not (_USE_WARM_UP and _USE_ROW_CACHE and _rows_native is not None and hasattr(state, "_warm_up")):
        return
    with _warm_condition:
        _warm_states.add(state)
        _run_warm_up()


def _serve_states() -> None:
    """The process serves states over REST (their routes are mounted): warm the states of running gateways from now on."""
    global _serving
    with _warm_condition:
        _serving = True
        _run_warm_up()


def _run_warm_up() -> None:
    # Under _warm_condition
    global _warm_thread
    if _serving and _warm_states and (_warm_thread is None or not _warm_thread.is_alive()):
        _warm_thread = threading.Thread(target=_warm_loop, name="csp-gateway state warm-up", daemon=True)
        _warm_thread.start()


def _forget_warm_up() -> None:
    """In a child process: the states and the thread are the parent's."""
    global _warm_condition, _warm_thread
    _warm_states.clear()
    _warm_condition = threading.Condition()
    _warm_thread = None


if hasattr(os, "register_at_fork"):  # Windows has no fork
    os.register_at_fork(after_in_child=_forget_warm_up)


def _stop_warm_up(state: Any) -> None:
    """Stop warming ``state``; the last state to stop waits for the thread to end, which it does after at most one step."""
    global _warm_thread
    with _warm_condition:
        if state not in _warm_states:
            return
        _warm_states.discard(state)
        thread = None
        if not _warm_states:
            thread, _warm_thread = _warm_thread, None
            _warm_condition.notify()
    if thread is not None:
        thread.join()


def _warm_loop() -> None:
    """Steps every state's warm-up pass in turn, starting a pass on a state with records inserted or changed since its last."""
    passes = {}
    began = {}
    pause = _WARM_PAUSE
    this = threading.current_thread()
    try:
        while True:
            with _warm_condition:
                waited = time.monotonic()
                if _warm_condition.wait_for(lambda: _warm_thread is not this, pause if passes else _WARM_IDLE):
                    return
                states = set(_warm_states)
            now = time.monotonic()
            # The GIL came back late, so another thread (the engine, say) keeps it busy: back off, down to a step per _WARM_IDLE
            pause = min(2 * pause, _WARM_IDLE) if passes and now - waited > pause + _WARM_PAUSE else _WARM_PAUSE
            if not (_USE_WARM_UP and _USE_ROW_CACHE):
                passes.clear()
                continue
            for state in states - passes.keys():
                if state._unwarmed and now - began.get(state, -math.inf) >= _WARM_IDLE:
                    began[state] = now
                    passes[state] = state._warm_up()
            for state in list(passes):
                try:
                    done = state not in states or next(passes[state], None) is None
                except Exception as err:  # noqa: BLE001 -- the warm-up is only ahead of queries, which encode what it does not
                    log.error(f"Warming up state raised exception {err}")
                    done = True
                if done:
                    del passes[state]
            for state in began.keys() - states:
                del began[state]
    except Exception:  # The next state to start warming begins another thread
        log.exception("State warm-up stopped")


def _fill_rows(snapshot: Any, positions: list[int], records: list) -> None:
    """``snapshot.fill(positions, _dump_records(records))``, with the records the native encoder writes encoded straight into the rows."""
    if not records:
        return
    cls = type(records[0])
    if (
        _base._encode_native is not None
        and getattr(getattr(cls, "_dump_json_list", None), "__func__", None) is GatewayStruct._dump_json_list.__func__
        and cls._list_serializers() is not None
        and (plan := cls._native_plan()) is not None
    ):
        # A chunk per call, as _dump_json_list encodes: one call holds the GIL throughout
        chunk = _base._DUMP_CHUNK
        declined = [
            start + index
            for start in range(0, len(records), chunk)
            for index in _base._encode_native.fill(plan, snapshot, positions[start : start + chunk], records[start : start + chunk])
        ]
        if not declined:
            return
        positions = [positions[i] for i in declined]
        records = [records[i] for i in declined]
    # The web layer imports this module
    from csp_gateway.server.web.routes.shared import _dump_records

    snapshot.fill(positions, _dump_records(records))


def _resolve_keyby_attr(record: Any, path: str) -> Any:
    """Resolve a (possibly dotted) attribute path on ``record``, returning ``None`` if any segment is missing."""
    obj = record
    for segment in path.split("."):
        if obj is None:
            return None
        obj = getattr(obj, segment, None)
    return obj


class StateType(CoreEnum):
    UNKNOWN = 0
    DEFAULT = 1
    DUCKDB = 2
    NATIVE = 3


class _EncodedRows(typing.NamedTuple):
    """The rows a query selected, as a ``rows.Snapshot``; the positions of those to encode, ascending; their records."""

    snapshot: Any
    missing: list[int]
    records: list[Any]


class StateQueryParams(BaseModel):
    # TODO
    ...


class BaseState(abc.ABC):
    """Abstract class for State"""

    @abc.abstractmethod
    def query(self, query: "Query" = None) -> list[Any]: ...

    @abc.abstractmethod
    def __iter__(self) -> Any: ...

    @abc.abstractmethod
    def insert(self, record: Any) -> None: ...

    @abc.abstractmethod
    def __repr__(self) -> str: ...


class DefaultState(BaseState):
    def __init__(self, keyby: tuple[str, ...] | str) -> None:
        super().__init__()
        # TODO psp?
        self._records: dict = {}
        self._keyby = keyby if isinstance(keyby, tuple) else (keyby,)

    @override
    def query(self, query: "Query" = None) -> list[Any]:
        # TODO
        max_depth = len(self._keyby)
        flattened = []

        to_visit: deque[tuple[list, dict, int]] = deque()
        to_visit.append(([], self._records, 0))

        while to_visit:
            key, structure, depth = to_visit.pop()

            if depth == max_depth:
                flattened.append(key + [structure])
            else:
                for subkey in structure:
                    to_visit.append((key + [subkey], structure[subkey], depth + 1))

        # Since elements of the key might be None, need to be careful.
        # We choose to have None records appear at the beginning
        # Taking str(subkey) handles the Enum case, as < not implemented for Enums
        flattened.sort(key=lambda e: [(subkey is not None, str(subkey)) for subkey in e[:-1]])
        to_return = [_[-1] for _ in flattened]

        # TODO parse query
        if query and query.filters:
            to_return = query.calculate(to_return)
        return to_return

    @override
    def __iter__(self) -> Any:
        yield from self._records

    @override
    def insert(self, record: Any) -> None:
        place = self._records

        for subkey in self._keyby:
            # extract the key from the record
            subkey_to_use = _resolve_keyby_attr(record, subkey)

            if subkey == self._keyby[-1]:
                # Put the element there if last
                place[subkey_to_use] = record

            if subkey_to_use not in place:
                place[subkey_to_use] = {}

            place = place[subkey_to_use]

    @override
    def __repr__(self) -> str:
        return pformat(self.query())


class DuckDBState:
    """State implementation using DuckDB as the object store and query engine"""

    # NOTE: The duckdb system here is pretty fragile, we should think of building a generict DuckDB interface
    # so that other parts of the codebase and use duckdb through the generic interface

    # NOTE: DuckDB is an OLAP database and not meant to be used as a OLTP database for frequent inserts.
    # We use DuckDB here for its strong analytics capabilities. Row by row insertions into DuckDB are not
    # recommended and will cause major slow downs, instead we bulk load new records into duckdb at certain
    # events: on query call, <more to be added>. This ensures that insert path is fast.
    # For bulk loading, we buffer the records in memory. When a bulk loading event occurs, the batch is
    # handed to DuckDB as an Arrow table and parsed there, then cleared.

    # Counter for creating new tables ids for the same type object. This is needed to create an independent
    # table for each instance of the DuckDBState class for any particular type
    TABLE_ID = Counter(1)

    def __init__(self, typ: type[BaseModel], keyby: tuple[str, ...] | str, schema: dict[str, str] | None = None) -> None:
        super().__init__()
        if schema is None:
            schema = {}
        # Type of record
        self._typ = typ
        # Table name for this instance of DuckDBState[<self._typ>] class
        self._table_name = f"{typ.__name__}_{DuckDBState.TABLE_ID.next()}"
        # Name of the ID column
        self._id_name = "duck_id"
        # Name of the record column
        self._col_name = "state"
        # Store the schema
        self._schema = schema
        self._schema_str = meteorjson.dumps(self._schema).decode()
        # NOTE: Each state operates on its own cursor of a single process-wide DuckDB instance (see
        #  _get_duckdb_cursor). We use a per-state cursor -- rather than one shared connection object --
        #  because DuckDB's Python API raises on pending/unfinished query results when a single
        #  connection is used concurrently from multiple states. Sharing the underlying instance keeps
        #  the worker-thread pool bounded globally instead of one pool per Struct channel. The table
        #  name (self._table_name) is unique per instance, so states never collide in the shared catalog.
        self._con = _get_duckdb_cursor()
        self._keyby = keyby
        # ID generator for new records. We cannot rely on the id in the record as that might or might not exist
        self._obj_id_generator = Counter(1)
        # Tree like structure to store the ids for records using the keys in self._keyby
        self._key_to_id = {}
        # Temporary structure to buffer records before bulk loading into DuckDB
        self._id_record_buffer = {}
        # Lock to prevent race conditions as multiple threads modify the record buffer
        self._buffer_lock = threading.Lock()
        # Lock to prevent race conditions as multiple threads modify the DB
        self._db_lock = threading.Lock()
        self._query_lock = threading.Lock()
        # Object store to recover the original struct. This links our generated ID with the record python object
        # Needed because there is no way to cleanly build the python object from the json dictionary
        self._obj_store = {}
        # The JSON of records served over REST, by the same IDs (a rows.RowStore); made by the first such query
        self._rows = None

        # Pre-build the group by part of the query, since the keyby values are passed during initialization
        # This is based on the keyby values passed during initialization of the state instance
        key_cols = []
        if isinstance(self._keyby, str):
            self._keyby = (self._keyby,)
        if isinstance(self._keyby, tuple):
            for keyby_term in self._keyby:
                if not DuckDBState.check_attr_schema(keyby_term, self._schema):
                    log.warning(f"Ignoring keyby with {keyby_term}, column not found")
                    continue
                key_cols.append(f"{self._col_name}.{keyby_term}")
        if key_cols:
            key_cols_str = ", ".join(key_cols)
            sort_cols_str = ", ".join([f"{item} ASC NULLS FIRST" for item in key_cols])
            self._group_str = f"GROUP BY {key_cols_str} ORDER BY {sort_cols_str}"
        else:
            self._group_str = ""

        # Create a type for the state object
        duckdb_type = self._con.sql(f"SELECT typeof(json_transform('{{}}', '{self._schema_str}'))").fetchall()[0][0]

        # Create the table
        self._con.sql(
            f"CREATE OR REPLACE TABLE '{self._table_name}' \
                ({self._id_name} BIGINT PRIMARY KEY, {self._col_name} {duckdb_type})"
        )

        # Name the bulk-load batch is registered under. Temp views are per-cursor and each state owns
        # its cursor, but the table name keeps it unambiguous when debugging a shared instance.
        self._batch_name = f"batch_{self._table_name}"

    # TODO: Improve this to support querying dicts and lists as well, currently it only
    # works with structs and primitive types
    @classmethod
    def check_attr_schema(cls, attr: str, schema: dict) -> bool:
        """Check if the attr being queried exists in the schema"""

        keys = attr.split(".")
        cur = schema
        try:
            for key in keys:
                cur = cur[key]
        except (TypeError, KeyError):
            return None
        if isinstance(cur, dict):
            return None
        else:
            return cur

    @staticmethod
    def _cast_sql(by: Any, attr_type: str) -> str:
        """The SQL of the constant a filter condition with a ``value`` or ``when`` compares against"""
        if by.value is not None:
            by_val = by.value
            if isinstance(by_val, str):
                # Escape single quotes (SQL string literal) to avoid parser errors / injection.
                escaped = by_val.replace("'", "''")
                by_val = f"'{escaped}'"
            return f"CAST({by_val} AS {attr_type})"
        return f"CAST('{by.when}' AS TIMESTAMP)"

    def query_schema(self) -> str:
        """Returns the schema for the duckdb table"""
        return self._schema_str

    #  TODO: Make Query hashable so that we can add @lru_cache() here, to avoid reconstructing an already seen query
    def construct_query(self, query: "Query") -> str:
        """Construct the query from the passed query object, and validate the query attributes by comparing to schema"""

        # Construct the filter part of the query
        conds = []
        # TODO: This is just a copy of the Filter behaviour, find a cleaner way so as to NOT duplicate code
        #  and provide a more generic query functionality
        if query:
            for filter in query.filters:
                attr_type = DuckDBState.check_attr_schema(filter.attr, self._schema)
                if not attr_type:
                    log.warning(f"Ignoring filter with {filter.attr}, column not found")
                    continue
                cond = "TRUE"
                if filter.by.value is not None or filter.by.when is not None:
                    cond = f"{self._col_name}.{filter.attr} {filter.by.where} {DuckDBState._cast_sql(filter.by, attr_type)}"
                elif filter.by.attr:
                    if not DuckDBState.check_attr_schema(filter.by.attr, self._schema):
                        log.warning(f"Ignoring filter with {filter.by.attr}, column not found")
                        continue
                    cond = f"{self._col_name}.{filter.attr} {filter.by.where} {self._col_name}.{filter.by.attr}"
                conds.append(cond)
        if conds:
            filter_str = "WHERE " + " AND ".join(conds)
        else:
            filter_str = ""

        # Combine the filter and groupby to get the final query
        if self._group_str:
            duckdb_query = f"SELECT last({self._id_name}) FROM '{self._table_name}' {filter_str} {self._group_str}"
        else:
            duckdb_query = f"SELECT {self._id_name} FROM '{self._table_name}' {filter_str}"
        return duckdb_query

    def load_data(self) -> None:
        with self._db_lock:
            with self._buffer_lock:
                buffer = self._id_record_buffer
                # Clear the record buffer
                self._id_record_buffer = {}

            # Early breakout if nothing new was added
            if len(buffer) == 0:
                return

            # TODO: Move this to a common place
            def default(obj: Any) -> Any:
                if isinstance(obj, set):
                    return list(obj)
                elif isinstance(obj, numpy.ndarray):
                    return obj.tolist()
                elif isinstance(obj, (PyEnum, CoreBaseEnum, CoreEnum)):
                    return obj.name
                else:
                    log.warning(f"Type({type(obj)}) cannot be json serialized please provide serializer: {obj} serializing to '' for now")
                    return ""

            # The object store is about to hold the new records, so their encoded rows are stale: dropped first,
            # so a batch whose encoding fails part-way leaves no row of a record it already swapped in
            if self._rows is not None:
                self._rows.invalidate(numpy.fromiter(buffer, dtype=numpy.int64, count=len(buffer)))

            ids = []
            docs = []
            for id, record in buffer.items():
                old = self._obj_store.get(id)
                # Insert into object store
                self._obj_store[id] = record
                if self._rows is not None and old is not None and old is not record:
                    # A record replaced is no longer served: its changes no longer concern the state
                    unwatch(old, self._watcher, id)

                ids.append(id)
                docs.append(record.to_json(default))

            # Hand the batch over as an Arrow table and let DuckDB parse the records across its worker
            # threads. Parsing per row beats parsing one concatenated blob, and the record JSON goes
            # over as data rather than as SQL text.
            batch = pyarrow.table(
                {
                    self._id_name: pyarrow.array(ids, type=pyarrow.int64()),
                    "doc": pyarrow.array(docs, type=pyarrow.string()),
                }
            )
            self._con.register(self._batch_name, batch)
            try:
                self._con.execute(
                    f"INSERT OR REPLACE INTO {self._table_name} \
                                SELECT {self._id_name}, json_transform(doc, '{self._schema_str}') \
                                FROM {self._batch_name}"
                )
            finally:
                self._con.unregister(self._batch_name)

    @override
    def query(self, query: "Query" = None) -> list[Any]:
        """Run the query on the duckdb table and return results"""
        # Build the query to run
        query_str = self.construct_query(query)
        with self._query_lock:
            # Bulk load the buffered records
            self.load_data()

            # The engine thread's buffered inserts run load_data on the same cursor, so the SELECT and
            # the object store lookup it feeds must exclude them.
            with self._db_lock:
                # Run query
                res = self._con.sql(query_str).fetchall()

                # Fetch the python objects from the object store using returned ids
                obj_res = [self._obj_store[row[-1]] for row in res]

        return obj_res

    def _query_encoded(self, query: "Query" = None) -> _EncodedRows | None:
        """``query`` as the encoded rows of the records it selects, the caller encoding those not held yet; None where
        the native row store is unavailable or the row cache is off."""
        if _rows_native is None or not _USE_ROW_CACHE:
            return None
        query_str = self.construct_query(query)
        with self._query_lock:
            self.load_data()

            # As in query: the snapshot of the rows and the records to encode for it come from the same state.
            with self._db_lock:
                if self._rows is None:
                    # IDs of served records changed in place since the last query, as the keys of a dict
                    self._changed = {}
                    self._watcher = register(self)
                    self._rows = _rows_native.RowStore()
                if self._changed:
                    changed = []
                    # Only queries take from it, one at a time; the threads changing records only add to it
                    while self._changed:
                        changed.append(self._changed.popitem()[0])
                    self._rows.invalidate(numpy.array(changed, dtype=numpy.int64))
                result = self._con.sql(query_str).fetchnumpy()
                ids = numpy.ascontiguousarray(next(iter(result.values())), dtype=numpy.int64)
                snapshot = self._rows.snapshot(ids)
                missing = snapshot.missing()
                missing_ids = ids[missing].tolist()
                records = [self._obj_store[obj_id] for obj_id in missing_ids]

        # Watched before they are encoded: a change from here on drops the row at the next query, and voids its fill
        # if that comes first; a change before this is encoded
        watch(records, self._watcher, missing_ids)
        # A record replaced since the snapshot may have been unwatched before it was watched
        for obj_id, record in zip(missing_ids, records):
            if self._obj_store.get(obj_id) is not record:
                unwatch(record, self._watcher, obj_id)
        return _EncodedRows(snapshot, missing, records)

    def _struct_changed(self, obj_id: int) -> None:
        """A served record, or a model in it, was changed in place: its row is dropped at the next query."""
        self._changed[obj_id] = None

    @override
    def __iter__(self) -> Any:
        buf = self.query()
        yield from buf

    @override
    def insert(self, record: BaseModel) -> None:
        """Insert new record into the table

        Create a new entry for the record in the table using the schema for the record type,
        and store the record in the object store. The record and the new table row are linked by a
        unique id in the table.
        """

        #  NOTE: Currently this methods keep approximately 2 copies of the record so that the orignal record
        # can be fully recovered and returned. There is work to improve the memory utilization of the
        # state class

        with self._buffer_lock:
            place = self._key_to_id

            obj_id = None
            for subkey in self._keyby:
                # extract the key from the record
                subkey_to_use = _resolve_keyby_attr(record, subkey)

                if subkey == self._keyby[-1]:
                    if subkey_to_use not in place:
                        place[subkey_to_use] = self._obj_id_generator.next()
                    obj_id = place[subkey_to_use]
                    self._id_record_buffer[obj_id] = record

                if subkey_to_use not in place:
                    place[subkey_to_use] = {}

                place = place[subkey_to_use]

        # If the buffer is large enough load into DuckDB
        if len(self._id_record_buffer) >= _DUCKDB_BUFFER_THRESHOLD_CURRENT:
            self.load_data()

    @override
    def __repr__(self) -> str:
        return pformat(self.query())


# Comparison operators as the store numbers them
_NATIVE_OPS = {"==": 0, "!=": 1, "<": 2, "<=": 3, ">": 4, ">=": 5}
# Python types whose values the store reads natively: the DuckDB type get_duckdb_schema_obj gives them,
# the pydantic core schema type of a plain field of the type, and the store's name for the kind
_NATIVE_TYPES = {
    str: ("VARCHAR", "str", "STR"),
    int: ("BIGINT", "int", "INT"),
    float: ("DOUBLE", "float", "FLOAT"),
    bool: ("BOOLEAN", "bool", "BOOL"),
    datetime.datetime: ("TIMESTAMP", "datetime", "TIMESTAMP"),
    datetime.date: ("DATE", "date", "DATE"),
    datetime.time: ("TIME", "time", "TIME"),
}


def _plain_fields(cls: Any) -> dict | None:
    """The core schema fields of a struct whose JSON writes each field's value as it is, or None.

    DuckDBState reads its columns from ``record.to_json()``, so a column is native only where that JSON
    is the attribute's value: GatewayStruct's own ``to_json`` and unset-field handling, no other model
    serializer, and ISO 8601 temporals.
    """
    if not (isinstance(cls, type) and issubclass(cls, GatewayStruct)) or cls._implicitly_unset is not GatewayStruct._implicitly_unset:
        return None
    if cls.to_json is not GatewayStruct.to_json or cls.model_dump_json is not GatewayStruct.model_dump_json:
        return None
    if cls.model_config.get("json_encoders") or cls.model_config.get("ser_json_temporal", "iso8601") != "iso8601":
        return None
    schema = cls.__pydantic_core_schema__
    if schema.get("type") == "definitions":
        schema = schema["schema"]
    while schema.get("type", "").startswith("function-") and "serialization" not in schema and "schema" in schema:
        schema = schema["schema"]
    if schema.get("type") != "model" or schema.get("serialization", {}).get("function") is not GatewayStruct._drop_implicitly_unset:
        return None
    fields = schema["schema"]
    while fields.get("type", "").startswith("function-") and "serialization" not in fields and "schema" in fields:
        fields = fields["schema"]
    return fields.get("fields") if fields.get("type") == "model-fields" else None


def _written_by_name(cls: Any, name: str, field: dict) -> bool:
    """Whether the JSON always writes the field, under its own name."""
    if field.get("serialization_exclude") or field.get("serialization_exclude_if") is not None:
        return False
    return not (cls.model_config.get("serialize_by_alias", False) and (field.get("serialization_alias") or name) != name)


def _plain_field_type(cls: Any, name: str, field: dict) -> str | None:
    """The core schema type under a field's validators and defaults, or None where the field is not written as its value."""
    if not _written_by_name(cls, name, field):
        return None
    if name == "timestamp" and _is_plain_timestamp(field):
        # GatewayStruct's own timestamp: `to_json` writes isoformat(), as pydantic writes a naive datetime
        return "datetime"
    schema = field["schema"]
    while True:
        kind = schema.get("type", "")
        if kind in ("model", "definition-ref"):
            # A nested struct, which _plain_fields checks for itself
            return kind
        if "serialization" in schema:
            return None
        if kind in ("default", "nullable") or (kind.startswith("function-") and "schema" in schema):
            schema = schema["schema"]
        elif kind.startswith("function-"):
            # A plain validator: the value is whatever it returns
            return None
        else:
            return kind


def _enum_field(cls: Any, name: str, field: dict, annotation: Any) -> bool:
    """Whether a field of an enum type is written by serializers that only see the member (no field serializer, no info)."""
    if not (isinstance(annotation, type) and issubclass(annotation, (CoreBaseEnum, PyEnum)) and _written_by_name(cls, name, field)):
        return False
    core = cls.__pydantic_core_schema__
    definitions = {definition["ref"]: definition for definition in core.get("definitions", ())} if core.get("type") == "definitions" else {}
    pending, seen = [field["schema"]], set()
    while pending:
        node = pending.pop()
        if isinstance(node, dict):
            if node.get("is_field_serializer") or node.get("info_arg"):
                return False
            if node.get("type") == "definition-ref" and node.get("schema_ref") not in seen:
                if node.get("schema_ref") not in definitions:
                    return False
                seen.add(node["schema_ref"])
                pending.append(definitions[node["schema_ref"]])
            pending.extend(node.values())
        elif isinstance(node, (list, tuple)):
            pending.extend(node)
    return True


def _native_columns(cls: Any, schema: dict, path: tuple[str, ...] = (), classes: tuple[type, ...] = ()) -> dict[str, tuple]:
    """The columns of ``schema`` the store reads natively, by dotted attribute: ``(path, classes, kind, duckdb type, members)``.

    ``members`` are an enum column's members, for `_enum_values` to give their values; empty for other columns.
    """
    fields = _plain_fields(cls)
    if fields is None:
        return {}
    columns = {}
    for name, annotation in model_metadata(cls, typed=True).items():
        if name not in schema or name not in fields:
            continue
        field_type = _plain_field_type(cls, name, fields[name])
        annotation, _ = _remove_optional(annotation)
        duck_type = schema[name]
        if isinstance(duck_type, dict):
            if field_type in ("model", "definition-ref") and isinstance(annotation, type) and issubclass(annotation, BaseModel):
                columns.update(_native_columns(annotation, duck_type, path + (name,), classes + (annotation,)))
            continue
        if duck_type == "VARCHAR" and _enum_field(cls, name, fields[name], annotation):
            # Aliases are the same object as their canonical member
            members = tuple({id(member): member for member in annotation.__members__.values()}.values())
            columns[".".join(path + (name,))] = (path + (name,), classes, _store_native.ENUM, duck_type, members)
            continue
        native = _NATIVE_TYPES.get(annotation)
        if native is None or native[0] != duck_type or native[1] != field_type:
            continue
        columns[".".join(path + (name,))] = (path + (name,), classes, getattr(_store_native, native[2]), duck_type, ())
    return columns


def _refuse(value: Any) -> Any:
    raise TypeError(f"{type(value).__name__} is not serializable")


def _enum_values(typ: Any, schema: dict, columns: dict[str, tuple]) -> dict[str, tuple]:
    """``columns`` with each enum column's members paired with the value DuckDBState's table holds for them.

    Each member is written in a record of ``typ`` that holds only it (as ``to_json`` writes it, refusing any
    fallback or serializer warning) and read back through ``json_transform`` with the state's schema, as
    DuckDBState loads a record. A member is left out (records holding it are answered by DuckDB) where its JSON
    is not a string, number or bool, where it fails, or where its value is NULL or another member's; None is held,
    as NULL, only where it is written as null. A column is left out where no member is left.
    """
    probes = []
    for name, (path, classes, kind, _, members) in columns.items():
        if kind != _store_native.ENUM:
            continue
        for member in (None, *members):
            probe = member
            for segment, cls in zip(reversed(path[1:]), reversed(classes)):
                probe = cls.model_construct(**{segment: probe})
            try:
                doc = typ.model_construct(**{path[0]: probe}).model_dump_json(fallback=_refuse, context={_PRESERVE_TZ: True}, warnings="error")
            except Exception:  # noqa: BLE001 -- not a value this column can hold natively
                doc = None
            probes.append((name, member, doc))
    if not probes:
        return columns
    sql = f"SELECT json_transform(doc, '{meteorjson.dumps(schema).decode()}') FROM (SELECT unnest($docs) AS doc)"
    rows = _get_duckdb_cursor().execute(sql, {"docs": [doc or "{}" for _, _, doc in probes]}).fetchall()
    values = {name: {} for name, _, _ in probes}
    for (name, member, doc), (transformed,) in zip(probes, rows):
        if doc is None:
            continue
        written = meteorjson.loads(doc)
        for segment in columns[name][0]:
            written = written.get(segment) if isinstance(written, dict) else None
            transformed = transformed.get(segment) if isinstance(transformed, dict) else None
        if member is None:
            if written is None and transformed is None:
                values[name][None] = None
        elif type(written) in (str, int, float, bool) and type(transformed) is str:
            values[name][member] = transformed
    result = {}
    for name, column in columns.items():
        if column[2] == _store_native.ENUM:
            counts = collections.Counter(values[name].values())
            held = tuple((member, value) for member, value in values[name].items() if member is None or counts[value] == 1)
            if not any(member is not None for member, _ in held):
                continue
            column = column[:4] + (held,)
        result[name] = column
    return result


@lru_cache(maxsize=1024)
def _duckdb_constant(sql: str, duck_type: str) -> tuple[bool, Any]:
    """``(native, value)``: the value DuckDB gives the constant ``sql`` of a filter, as the store compares it.

    Not native for a temporal value DuckDB holds as infinite. Raises as the query with the constant would.
    """
    con = _get_duckdb_cursor()
    if duck_type == "TIMESTAMP":
        finite, value = con.sql(f"SELECT isfinite(e), epoch_us(e) FROM (SELECT {sql} AS e)").fetchall()[0]
    elif duck_type == "DATE":
        days = "CASE WHEN isfinite(e) THEN e - DATE '1970-01-01' END"
        finite, value = con.sql(f"SELECT isfinite(e), {days} FROM (SELECT {sql} AS e)").fetchall()[0]
    elif duck_type == "TIME":
        finite, value = True, con.sql(f"SELECT epoch_us(e) FROM (SELECT {sql} AS e)").fetchall()[0][0]
    else:
        finite, value = True, con.sql(f"SELECT {sql}").fetchall()[0][0]
    return bool(finite), value


def _native_constant(by: Any, duck_type: str) -> tuple[bool, Any]:
    """``(native, value)``: the constant a ``value`` or ``when`` condition compares a column of ``duck_type`` against.

    Where the value is already of the column's kind it is taken as it is; otherwise DuckDB evaluates the very cast
    DuckDBState's query would, so a mismatched value compares (or fails) exactly as it does there.
    """
    value = by.value
    if value is not None:
        if duck_type == "BIGINT" and type(value) is int and -(2**63) <= value < 2**63:
            return True, value
        if duck_type == "DOUBLE" and ((type(value) is float and math.isfinite(value)) or (type(value) is int and abs(value) <= 2**53)):
            return True, float(value)
        if duck_type == "VARCHAR" and type(value) is str and "\x00" not in value and _encodable(value):
            return True, value
    elif type(by.when) is datetime.datetime and by.when.tzinfo is None and duck_type == "TIMESTAMP":
        return True, (by.when - _EPOCH) // _MICROSECOND
    return _duckdb_constant(DuckDBState._cast_sql(by, duck_type), duck_type)


_EPOCH = datetime.datetime(1970, 1, 1)
_MICROSECOND = datetime.timedelta(microseconds=1)


def _encodable(value: str) -> bool:
    try:
        value.encode()
    except UnicodeEncodeError:
        return False
    return True


class NativeState:
    """State backed by the Rust extension's keyed index (``csp_gateway.csp_gateway.store``), answering every query as DuckDBState would.

    The store orders by key and filters on the plain scalar and enum fields it reads natively. A query it cannot answer
    (another column, columns of different types, a value not exactly its column's type) goes to a DuckDB table of the
    state's records, made by the first such query and kept current by later ones. A record it cannot key (a key value not
    exactly its field's type, a record of a subclass) hands the whole state over to a DuckDBState.
    """

    def __init__(self, typ: type[BaseModel], keyby: tuple[str, ...], schema: dict, columns: dict[str, tuple]) -> None:
        self._typ = typ
        self._keyby = keyby
        self._schema = schema
        # Key columns first, in key order, then every other column the store reads natively
        names = list(keyby) + [name for name in columns if name not in keyby]
        self._columns = {name: (number, columns[name][3]) for number, name in enumerate(names)}
        self._store = _store_native.Store(typ, [columns[name][:3] + columns[name][4:] for name in names], len(keyby))
        # The JSON of records served over REST, by row and record version (a rows.RowStore); made by the first such query
        self._rows = None
        # The number this state watches the records it serves with, for changes made to them in place
        self._watcher = None
        # The DuckDB table for the queries the store cannot answer, by the store's rows; made by the first such query
        self._shadow = None
        self._shadow_lock = threading.Lock()
        # From the first record the store could not key until a DuckDBState takes over: the latest record of each key,
        # in the order of their keys' first insert (the order DuckDBState numbers them)
        self._pending = None
        self._pending_lock = threading.Lock()
        self._delegate = None
        self._delegate_lock = threading.Lock()
        # Whether a record was inserted or changed in place since the warm-up last began a pass over the rows
        self._unwarmed = False

    @override
    def insert(self, record: BaseModel) -> None:
        if self._pending is None:
            done = self._store.upsert(record)
            if done is not None:
                row, replaced = done
                self._unwarmed = True
                if self._watcher is not None and replaced is not None and replaced is not record:
                    # A record replaced is no longer served: its changes no longer concern the state
                    unwatch(replaced, self._watcher, row)
                return
        with self._pending_lock:
            if self._delegate is None:
                if self._pending is None:
                    log.warning(
                        f"{self._typ.__name__} state: a {type(record).__name__} record cannot be keyed natively; handing the state to DuckDBState"
                    )
                    self._pending = {}
                self._pending[tuple(_resolve_keyby_attr(record, term) for term in self._keyby)] = record
                return
        self._delegate.insert(record)

    def _delegated(self) -> DuckDBState | None:
        """The DuckDBState that holds the state once a record could not be keyed natively, built on first use."""
        if self._pending is None or self._delegate is not None:
            return self._delegate
        with self._delegate_lock:
            if self._delegate is None:
                delegate = DuckDBState(self._typ, self._keyby, self._schema)
                # The store refuses every insert once it refused one, so its view holds every record it took,
                # in the order of their keys' first insert (the order DuckDBState numbers them)
                view = self._store.view()
                self._replay(delegate, view.records(numpy.arange(len(view), dtype=numpy.int64)))
                with self._pending_lock:
                    pending, self._pending = self._pending, {}
                self._replay(delegate, pending.values())
                # The rest with the writer held back, so a writer faster than the replay cannot keep it going
                with self._pending_lock:
                    self._replay(delegate, self._pending.values())
                    self._pending = {}
                    self._delegate = delegate
                # The DuckDBState holds every record now: let go of the store, its rows and its DuckDB table,
                # which queries still running keep for as long as they need them
                self._store = self._rows = None
                if self._watcher is not None:
                    unregister(self._watcher)
                with self._shadow_lock:
                    shadow, self._shadow = self._shadow, None
                    if shadow is not None:
                        # Tables outlive their DuckDBState in the shared database
                        with shadow._db_lock:
                            shadow._con.execute(f"DROP TABLE IF EXISTS '{shadow._table_name}'")
        return self._delegate

    @staticmethod
    def _replay(delegate: DuckDBState, records: Any) -> None:
        for record in records:
            try:
                delegate.insert(record)
            except Exception as err:  # noqa: BLE001 -- as _StateManager.insert, which would have inserted it
                log.error(f"Inserting state raised exception {err}")

    def _conditions(self, query: "Query", warnings: list[str]) -> list[tuple] | None:
        """The store's conditions for ``query``, or None where DuckDB has to answer it; mirrors DuckDBState.construct_query."""
        conditions = []
        for filter in query.filters if query else ():
            attr_type = DuckDBState.check_attr_schema(filter.attr, self._schema)
            if not attr_type:
                warnings.append(f"Ignoring filter with {filter.attr}, column not found")
                continue
            by = filter.by
            column = self._columns.get(filter.attr)
            if by.value is not None or by.when is not None:
                if column is None or (by.value is None and attr_type != "TIMESTAMP"):
                    # A `when` compares as TIMESTAMP, which other column types are cast to (or fail) in DuckDB
                    return None
                try:
                    native, value = _native_constant(by, attr_type)
                except Exception:  # noqa: BLE001 -- DuckDB fails the query, logging as DuckDBState does
                    return None
                if not native:
                    return None
                conditions.append((column[0], _NATIVE_OPS[by.where], False, value))
            elif by.attr:
                if not DuckDBState.check_attr_schema(by.attr, self._schema):
                    warnings.append(f"Ignoring filter with {by.attr}, column not found")
                    continue
                other = self._columns.get(by.attr)
                if column is None or other is None or other[1] != column[1]:
                    return None
                conditions.append((column[0], _NATIVE_OPS[by.where], True, other[0]))
        return conditions

    def _shadow_ids(self, store: Any, query: "Query") -> tuple[Any, numpy.ndarray] | None:
        """A view of ``store`` and the rows of it DuckDB selects for ``query``, from the shadow table brought up to that view.

        None where a DuckDBState took the state over since ``store`` was taken from it.
        """
        with self._shadow_lock:
            if self._delegate is not None:
                return None
            if self._shadow is None:
                log.info(f"{self._typ.__name__} state: answering a query natively is not supported, loading the state into DuckDB")
                self._shadow = DuckDBState(self._typ, self._keyby, self._schema)
            shadow = self._shadow
            query_str = shadow.construct_query(query)
            view = store.view()
            with shadow._buffer_lock:
                shadow._id_record_buffer.update(zip(*view.changes()))
            shadow.load_data()
            with shadow._db_lock:
                result = shadow._con.sql(query_str).fetchnumpy()
        return view, numpy.ascontiguousarray(next(iter(result.values())), dtype=numpy.int64)

    @override
    def query(self, query: "Query" = None) -> list[Any]:
        return self._answer(query, encoded=False)

    def _query_encoded(self, query: "Query" = None) -> _EncodedRows | None:
        """``query`` as encoded rows, as DuckDBState._query_encoded answers; rows are kept by row and record version."""
        if _rows_native is None or not _USE_ROW_CACHE:
            return None
        return self._answer(query, encoded=True)

    def _answer(self, query: "Query", encoded: bool) -> Any:
        def delegated() -> Any:
            return self._delegate._query_encoded(query) if encoded else self._delegate.query(query)

        # Taken first: a hand-over lets go of the store and its rows only once a delegate is there to answer instead
        store, row_store = self._store, self._rows if encoded else None
        if self._delegated() is not None:
            return delegated()
        if encoded and row_store is None:
            row_store = self._row_store()
            if row_store is None:
                return delegated()
        warnings = []
        conditions = self._conditions(query, warnings)
        found = None if conditions is None else store.view().query(conditions, row_store)
        if found is not None:
            for warning in warnings:
                log.warning(warning)
        else:
            shadow = self._shadow_ids(store, query)
            if shadow is None:
                return delegated()
            view, ids = shadow
            found = view.records(ids, row_store)
        if not encoded:
            return found
        snapshot, missing, records, rows = found
        self._watch(store, records, rows)
        return _EncodedRows(snapshot, missing, records)

    def _row_store(self) -> Any:
        """The rows.RowStore of the state, made on first use; None once a DuckDBState took the state over."""
        if self._rows is None:
            with self._delegate_lock:
                if self._rows is None and self._delegate is None:
                    self._watcher = register(self)
                    self._rows = _rows_native.RowStore()
        return self._rows

    def _watch(self, store: Any, records: list, rows: list[int]) -> None:
        """Watches the records of ``rows`` before they are encoded, then lets go of those replaced since, as in DuckDBState._query_encoded."""
        watch(records, self._watcher, rows)
        for row, record, now in zip(rows, records, store.view().records(numpy.array(rows, dtype=numpy.int64))):
            if now is not record:
                unwatch(record, self._watcher, row)

    def _warm_up(self) -> Any:
        """A pass over the rows encoding those no query has encoded yet, a step at a time (see _warm_loop)."""
        self._unwarmed = False
        start = 0
        # Rows per step: from one, so that a first step of large rows is short too
        size = 1
        while True:
            store = self._store
            # Nothing to warm in a state being handed over to a DuckDBState
            row_store = self._row_store() if store is not None and self._pending is None else None
            if row_store is None:
                return
            view = store.view()
            if not start:
                # Sorts the keys added since, and keeps their order for queries: the first query sorts every key otherwise
                view.query([(0, _NATIVE_OPS["!="], True, 0)])
            ids = numpy.arange(start, min(start + _WARM_SCAN, len(view)), dtype=numpy.int64)
            found = view.records(ids, row_store) if len(ids) else None
            # Not held across steps: a view keeps every record it holds alive, replaced or not
            del view
            if found is None:
                return
            start += len(ids)
            snapshot, missing, records, rows = found
            at = 0
            while at < len(missing):
                batch = slice(at, at + size)
                began = time.perf_counter()
                self._watch(store, records[batch], rows[batch])
                try:
                    _fill_rows(snapshot, missing[batch], records[batch])
                except Exception:  # noqa: BLE001, S110 -- left to the query, which raises as it would have
                    pass
                took = time.perf_counter() - began
                at = batch.stop
                # Fewer rows per step where they are large, more again (up to _WARM_BATCH) where they are not
                size = max(1, int(size * _WARM_STEP / took)) if took > _WARM_STEP else min(_WARM_BATCH, size + size // 4 + 1)
                yield True
            yield True

    def _struct_changed(self, row: int) -> None:
        """A served record, or a model in it, was changed in place: a new version of it, for its row and columns."""
        store = self._store
        if store is not None:
            store.touch(row)
            self._unwarmed = True

    @override
    def __iter__(self) -> Any:
        buf = self.query()
        yield from buf

    @override
    def __repr__(self) -> str:
        return pformat(self.query())


def _native_state(typ: Any, keyby: Any, schema: dict) -> NativeState | None:
    """A NativeState for states of ``typ`` keyed by ``keyby``, or None where the store cannot hold them as DuckDBState would."""
    if _store_native is None:
        return None
    if isinstance(keyby, str):
        keyby = (keyby,)
    # DuckDBState groups only by a tuple of distinct terms that are all columns
    if not isinstance(keyby, tuple) or not keyby or len(set(keyby)) != len(keyby):
        return None
    # DuckDB fails to make the table of a struct with names equal but for ASCII case, as DuckDBState shows
    if _case_clash(schema):
        return None
    columns = _enum_values(typ, schema, _native_columns(typ, schema))
    if not all(isinstance(term, str) and term in columns for term in keyby):
        return None
    return NativeState(typ, keyby, schema, columns)


def _case_clash(schema: dict) -> bool:
    """Whether two names at one level of ``schema`` differ only in ASCII case, as DuckDB compares names."""
    folded = {name.encode().lower() for name in schema}
    return len(folded) != len(schema) or any(isinstance(sub, dict) and _case_clash(sub) for sub in schema.values())


def _remove_optional(cls: Any) -> tuple[Any, bool]:
    # Accept both typing.Optional[X]/typing.Union[X, None] and the PEP 604 ``X | None`` form.
    # The former have get_origin() is typing.Union; the latter is a types.UnionType.
    if typing.get_origin(cls) in (typing.Union, types.UnionType):
        args = typing.get_args(cls)
        non_none_args = [arg for arg in args if arg is not type(None)]
        if len(non_none_args) == 1:
            return (non_none_args[0], True)
    return (cls, False)


def get_duckdb_schema_obj(parent: Any, key: Any, cls: Any) -> tuple[Any, bool]:
    """Create a schema for the passed type object"""

    annotation = model_metadata(parent, typed=True)[key]
    annotation, removed = _remove_optional(annotation)
    if removed:
        cls = annotation
    if not isinstance(cls, type):
        if isinstance(cls, list):
            cls = list
        elif isinstance(cls, dict):
            cls = dict
        elif isinstance(cls, set):
            cls = set
        else:
            return (cls, False)

    if issubclass(cls, BaseModel):
        # Recursive handling
        return get_duckdb_schema_struct(cls)

    if issubclass(cls, set):
        cls = list

    if issubclass(cls, list):
        #  NOTE: Need to find a clean way to handle different list types (list, numpy arrays, etc)
        #  NOTE: List updates are not supported by duckdb at the moment, so just keep them as strings instead
        #  try:
        #      annotation = parent.__full_metadata_typed__[key]
        #      val_type = typing.get_args(annotation)[0]
        #      new_val_type = get_duckdb_schema_obj(None, None, val_type)
        #      cls = list[val_type]
        #  except (KeyError, IndexError, AttributeError):
        #      log.warning(f"Cannot handle list schema in DuckDB {parent}[{key}]{cls}")
        cls = str
    elif issubclass(cls, dict):
        #  NOTE: Need to find a clean way to handle different dict types (dict, typing.Dict, OrderedDict, etc)
        #  NOTE: Dictionary updates are not supported by duckdb yet, so just keep them as strings instead
        #  try:
        #      annotation = parent.__full_metadata_typed__[key]
        #      key_type = typing.get_args(annotation)[0]
        #      new_key_type = get_duckdb_schema_obj(None, None, key_type)
        #      val_type = typing.get_args(annotation)[1]
        #      new_val_type = get_duckdb_schema_obj(None, None, val_type)
        #      cls = dict[key_type, val_type]
        #  except (KeyError, IndexError):
        #      log.warning(f"Cannot handle dict schema in DuckDB {parent}[{key}]{cls}")
        cls = str
    elif issubclass(cls, (CoreBaseEnum, PyEnum)):
        # Enums become strings
        cls = str
    elif issubclass(cls, datetime.datetime):
        cls = "datetime"
    elif issubclass(cls, datetime.date):
        cls = "date"
    elif issubclass(cls, datetime.time):
        cls = "time"
    elif issubclass(cls, datetime.timedelta):
        # NOTE: timedelta not supported in duckdb
        cls = str

    try:
        # Convert type to a duckdb type
        return (str(duckdb.sqltypes.DuckDBPyType(cls)), True)
    except Exception:  # noqa: BLE001 -- any conversion failure means the type is unsupported in duckdb; fall back
        # TODO: Be more specific in the exception we need to handle here
        return (cls, False)


def get_duckdb_schema_struct(cls: type[BaseModel]) -> tuple[dict, bool]:
    """Create a partial schema for the struct consisting of parts that can be json_serialized and
    stored in duckdb"""

    orig_type_info = {k: v for k, v in model_metadata(cls).items() if not k.startswith("_")}
    new_type_info = {}
    use_duckdb = False

    for k, v in orig_type_info.items():
        item_schema, use_duckdb_item = get_duckdb_schema_obj(cls, k, v)
        if use_duckdb_item:
            new_type_info[k] = item_schema
            use_duckdb = True
        else:
            log.warning(f"Cannot support {cls.__name__}.{k}:{v} in duckdb")

    return (new_type_info, use_duckdb)


# NOTE: For runtime state instances, always use the _StateManager[<typ>] API.
# State() called directly is the annotation marker form used in
# `Annotated[ts[X], State(keyby=..., indexer=..., alias=...)]`.
# State[T] is sugar that delegates to _StateManager[T] for backward compatibility.


class State:
    """Annotation marker for declaring state on a channel.

    Usage::

        class MyChannels(GatewayChannels):
            orders: Annotated[ts[OrderStruct], State(keyby=("id", "x"))] = None

    This is equivalent to calling ``channels.set_state("orders", ("id", "x"))``
    in the module's ``connect`` method.

    For backward compatibility, ``State[T]`` delegates to ``_StateManager[T]``
    to create runtime state instances.
    """

    _meta_keyby: tuple[str, ...] | str = ("id",)
    _meta_indexer: str | int | None = None
    _meta_alias: str | None = None

    def __init__(
        self,
        keyby: tuple[str, ...] | str = ("id",),
        indexer: str | int | None = None,
        alias: str | None = None,
    ) -> None:
        self._meta_keyby = keyby
        self._meta_indexer = indexer
        self._meta_alias = alias


class _StateManager(BaseState, State):
    """Runtime state container that dispatches to DefaultState, DuckDBState or NativeState.

    Use via ``_StateManager[T](keyby=...)`` to create a parameterized instance.
    Inherits from State so that ``isinstance(mgr, State)`` is True.
    """

    def __init__(
        self,
        keyby: tuple[str, ...] | str = ("id",),
    ) -> None:
        typ = getattr(self, "_typ", None)
        if typ is None:
            raise TypeError("_StateManager must be parameterized with a type: _StateManager[MyStruct](keyby=...)")

        if _USE_DUCKDB_STATE and isinstance(typ, type) and issubclass(typ, BaseModel):
            schema, use_duckdb = get_duckdb_schema_struct(typ)
            if use_duckdb:
                try:
                    native = _native_state(typ, keyby, schema) if _USE_NATIVE_STATE else None
                except Exception as err:  # noqa: BLE001 -- NativeState is optional; DuckDBState backs the state instead
                    log.warning(f"{getattr(typ, '__name__', typ)} state: not backed natively, as {err!r}; using DuckDBState")
                    native = None
                self._state_impl = DuckDBState(typ, keyby, schema) if native is None else native
                self._state_type = StateType.DUCKDB if native is None else StateType.NATIVE
                return
        self._state_impl = DefaultState(keyby)
        self._state_type = StateType.DEFAULT

    def state_type(self) -> StateType:
        """Return the state type being used internally"""
        return self._state_type

    @override
    def query(self, query: "Query" = None) -> list[Any]:
        # NOTE: These try catch blocks for the experimental duckdb state specialization
        #       Remove them when duckdb state has become stable
        try:
            return self._state_impl.query(query)
        except Exception as err:  # noqa: BLE001 -- experimental duckdb safety net (see NOTE above); never fail queries
            log.error(f"Querying state raised exception {err}")
            return []

    def _query_encoded(self, query: "Query" = None) -> _EncodedRows | list[Any] | None:
        """``query`` as encoded rows, for REST: None where the state cannot answer so, and [] where ``query`` would fail."""
        query_encoded = getattr(self._state_impl, "_query_encoded", None)
        if query_encoded is None:
            return None
        try:
            return query_encoded(query)
        except Exception as err:  # noqa: BLE001 -- the same safety net as query
            log.error(f"Querying state raised exception {err}")
            return []

    @override
    def __iter__(self) -> Any:
        self._state_impl.__iter__()

    @override
    def insert(self, record: Any) -> None:
        # NOTE: These try catch blocks for the experimental duckdb state specialization
        #       Remove them when duckdb state has become stable
        try:
            self._state_impl.insert(record)
        except Exception as err:  # noqa: BLE001 -- experimental duckdb safety net (see NOTE above); never fail inserts
            log.error(f"Inserting state raised exception {err}")

    @override
    def __repr__(self) -> str:
        return self._state_impl.__repr__()

    @classmethod
    @lru_cache
    def __class_getitem__(cls: type, typ: type) -> Any:
        new_cls = type(f"_StateManager[{typ.__name__}]", (_StateManager,), {})
        new_cls._typ = typ
        return new_cls


# Attach __class_getitem__ to State for backward-compat: State[T] -> _StateManager[T]
State.__class_getitem__ = classmethod(lru_cache()(lambda cls, typ: _StateManager[typ]))  # type: ignore[attr-defined]


def build_track_state_node(edge: Any, keyby: str | tuple[str, ...]) -> Any:
    @csp.node
    def _track_state_node(  # type: ignore[no-untyped-def]
        ts: ts[edge.tstype.typ], keyby: object
    ) -> ts[_StateManager[edge.tstype.typ]]:
        with csp.state():
            s_tracker = _StateManager[edge.tstype.typ](keyby)
        with csp.start():
            _start_warm_up(s_tracker._state_impl)
        with csp.stop():
            _stop_warm_up(s_tracker._state_impl)
        if csp.ticked(ts):
            s_tracker.insert(ts)
            csp.output(s_tracker)

    return _track_state_node(edge, keyby)
