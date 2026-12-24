import abc
import datetime
import logging
import os
import threading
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

from csp_gateway.utils.struct.psp import model_metadata

if typing.TYPE_CHECKING:
    from csp_gateway.utils import Query

_DUCKDB_BUFFER_THRESHOLD_ORIGINAL = 1000000
_DUCKDB_BUFFER_THRESHOLD_CURRENT = _DUCKDB_BUFFER_THRESHOLD_ORIGINAL
_USE_DUCKDB_STATE = True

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
    "State",
    "StateType",
    "build_track_state_node",
    "disable_duckdb_state",
    "enable_duckdb_state",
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
                if filter.by.value is not None:
                    by_val = filter.by.value
                    if isinstance(by_val, str):
                        # Escape single quotes (SQL string literal) to avoid parser errors / injection.
                        escaped = by_val.replace("'", "''")
                        by_val = f"'{escaped}'"
                    cond = f"{self._col_name}.{filter.attr} {filter.by.where} CAST({by_val} AS {attr_type})"
                elif filter.by.when is not None:
                    cond = f"{self._col_name}.{filter.attr} {filter.by.where} CAST('{filter.by.when}' AS TIMESTAMP)"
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

            ids = []
            docs = []
            for id, record in buffer.items():
                # Insert into object store
                self._obj_store[id] = record

                ids.append(id)
                # GatewayStruct has csp's `to_json`; any other pydantic model is dumped as pydantic dumps it, by field name.
                docs.append(record.to_json(default) if hasattr(record, "to_json") else record.model_dump_json(by_alias=False, fallback=default))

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
    """Runtime state container that dispatches to DefaultState or DuckDBState.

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
                self._state_impl = DuckDBState(typ, keyby, schema)
                self._state_type = StateType.DUCKDB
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
        if csp.ticked(ts):
            s_tracker.insert(ts)
            csp.output(s_tracker)

    return _track_state_node(edge, keyby)
