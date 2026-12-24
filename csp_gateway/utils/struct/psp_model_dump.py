"""What keeps a Perspective column equal to what pydantic's `model_dump` gives for it.

`psp.py` builds a struct type's Arrow columns straight from its instances' attributes. An attribute
equals what `model_dump` returns unless a pydantic serializer runs on the way, so everything here is
for the struct types that have one: finding the serializers in pydantic's core schema, deciding how
each column has to be read, and reading a column, or the whole struct type, through `model_dump`
where the attribute could differ.
"""

from __future__ import annotations

import types
from collections.abc import Callable, Iterable
from dataclasses import is_dataclass
from datetime import date, datetime
from typing import TYPE_CHECKING, Any, NamedTuple

import meteorjson
import pyarrow
from csp import Enum as CspEnum
from pydantic_core import SchemaSerializer, core_schema

if TYPE_CHECKING:
    from .psp import _ArrowSpec, _Column

__all__ = ()


class _NeedsDump(Exception):
    """A dict holds a value `model_dump` would change, so its JSON text has to be written from the dumped dict."""


def _raw_default(value: Any) -> str:
    """`_json_str`'s fallback for a dict as its attribute holds it: text, for a value `model_dump` leaves as it is."""
    # `model_dump` turns models and dataclasses into dicts, runs generators, and rebuilds sets, whose text follows their order.
    if isinstance(value, (set, frozenset, types.GeneratorType)) or is_dataclass(value) or hasattr(type(value), "__pydantic_serializer__"):
        raise _NeedsDump
    return str(value)


def _raw_json_str(value: Any) -> str:
    """`_json_str` of a dict as its attribute holds it; `_NeedsDump` where the dumped dict could give other text."""
    try:
        # meteorjson writes dataclasses itself unless told not to, and `model_dump` can write them differently.
        return meteorjson.dumps(value, default=_raw_default, option=meteorjson.OPT_NON_STR_KEYS | meteorjson.OPT_PASSTHROUGH_DATACLASS).decode()
    except meteorjson.JSONEncodeError as error:
        raise _NeedsDump from error


def _filler(spec: _ArrowSpec, own: Callable[[_ArrowSpec], Callable[[dict, Any], None] | None]) -> Callable[[dict, Any], None] | None:
    """For the `model_dump` path: applies `own` to a dumped row and the record it was dumped from, and to the structs in them.

    `own(spec)` is what to apply to the rows of one struct type, or None. None if neither `spec` nor a
    struct nested in it has anything to apply.
    """
    fill_own = own(spec)
    nested = {}
    for column in spec.columns:
        if column.kind == "struct":
            fill_nested = _filler(spec.nested[column.name], own)
            if fill_nested is not None:
                nested[column.name] = (fill_nested, column.is_list)
    if fill_own is None and not nested:
        return None

    def fill(row: dict, record: Any) -> None:
        if fill_own is not None:
            fill_own(row, record)
        for name, (fill_nested, is_list) in nested.items():
            dumped = row.get(name)
            if dumped is None:
                continue
            value = getattr(record, name)
            if not is_list:
                fill_nested(dumped, value)
                continue
            for dumped_element, element in zip(dumped, value):
                if dumped_element is not None:
                    fill_nested(dumped_element, element)

    return fill


def _declared_filler(spec: _ArrowSpec) -> Callable[[dict, Any], None] | None:
    """Sets the declared columns of a dumped row from the record.

    Not one that reads its field where the record leaves that field unset: `model_dump` left it out of the row,
    and so is the column.
    """
    from .psp import _column_reader, _holds_timestamp, _reads_its_field, _utc_within

    declared = [column for column in spec.columns if column.kind == "declared"]
    if not declared:
        return None
    readers = {column.name: _column_reader(column.name, column.declared) for column in declared}
    for column in declared:
        if _holds_timestamp(column.declared.type):
            # These rows are made a table of as they are, where the attribute path builds the column: see `_utc`.
            readers[column.name] = lambda record, read=readers[column.name]: _utc_within(read(record))
    of_fields = {column.name for column in declared if _reads_its_field(column.declared) and column.name in spec.cls.model_fields}

    def fill(row: dict, record: Any) -> None:
        implicitly_unset = getattr(record, "_implicitly_unset", None) if of_fields else None
        unset = of_fields & implicitly_unset() if implicitly_unset is not None else ()
        for name, read in readers.items():
            if name not in unset:
                row[name] = read(record)

    return fill


def _rows_filler(spec: _ArrowSpec) -> Callable[[dict, Any], None] | None:
    """Sets the columns of a dumped row that hold records that are not pydantic models, from the record.

    `model_dump` gives each of those in a form of its own, where it gives one at all. They are read by the
    reader of their own type, as they are wherever else they are held, and only where the row has the field.
    """
    from .psp import _list_builder

    builds = {
        column.name: _list_builder(column.rows[1], field.type, False) if column.is_list else column.rows[1]
        for column, field in zip(spec.columns, spec.fields)
        if column.kind == "rows"
    }
    if not builds:
        return None

    def fill(row: dict, record: Any) -> None:
        for name, build in builds.items():
            if name in row:
                value = getattr(record, name)
                # An empty list is the common case of a list of records, and needs no array built to say so.
                row[name] = value if value is None or value == [] else build([value]).to_pylist()[0]

    return fill


def _rows_columns(spec: _ArrowSpec) -> dict[str, Callable[[list], pyarrow.Array]]:
    """What builds each column of `spec` that holds records that are not pydantic models, by name."""
    from .psp import _list_builder

    return {
        column.name: _list_builder(column.rows[1], field.type, False) if column.is_list else column.rows[1]
        for column, field in zip(spec.columns, spec.fields)
        if column.kind == "rows"
    }


def _from_json(arrow_type: pyarrow.DataType) -> Callable[[Any], Any]:
    """Turns a JSON-mode value into what a column of `arrow_type` is built from: JSON has dates and times as text."""
    if pyarrow.types.is_timestamp(arrow_type) or pyarrow.types.is_date(arrow_type):
        parse = datetime.fromisoformat if pyarrow.types.is_timestamp(arrow_type) else date.fromisoformat
        return lambda value: parse(value) if isinstance(value, str) else value
    if pyarrow.types.is_list(arrow_type):
        element = _from_json(arrow_type.value_type)
        return lambda value: [element(item) for item in value] if isinstance(value, list) else value
    if pyarrow.types.is_struct(arrow_type):
        children = {field.name: _from_json(field.type) for field in arrow_type}
        return lambda value: {k: children[k](v) if k in children else v for k, v in value.items()} if isinstance(value, dict) else value
    return lambda value: value


def _json_filler(spec: _ArrowSpec) -> Callable[[dict, Any], None] | None:
    """Sets the JSON-serialized columns of a dumped row from a JSON-mode dump of the record.

    Only the fields the row has, so that a serializer is not run on a field the record leaves unset.
    This is a second dump of every record, after the first: the slowest way a struct type is read.
    """
    converts = {field.name: _from_json(field.type) for field in spec.fields if field.name in spec.json}
    if not converts:
        return None

    def fill(row: dict, record: Any) -> None:
        names = converts.keys() & row.keys()
        if names:
            dumped = record.model_dump(mode="json", include=names, by_alias=False, warnings=False)
            for name in names & dumped.keys():
                row[name] = converts[name](dumped[name])

    return fill


def _json_only(serializer: dict) -> bool:
    return serializer.get("when_used", "always") in ("json", "json-unless-none")


def _resolve(schema: dict, definitions: dict) -> dict:
    """Follow definition references and validator wrappers, which carry no serialization of their own."""
    while True:
        kind = schema.get("type", "")
        if kind == "definition-ref":
            schema = definitions[schema["schema_ref"]]
        elif kind.startswith("function-") and "serialization" not in schema and "schema" in schema:
            schema = schema["schema"]
        else:
            return schema


def _model_schema(cls) -> tuple[dict, dict, dict] | None:
    """`cls`'s pydantic core schema as its model, its fields by name and the definitions they share; None for another shape."""
    schema = cls.__pydantic_core_schema__
    definitions: dict = {}
    if schema.get("type") == "definitions":
        definitions = {d["ref"]: d for d in schema["definitions"]}
        schema = schema["schema"]
    model = _resolve(schema, definitions)
    if model.get("type") != "model":
        return None
    model_fields = _resolve(model["schema"], definitions)
    if model_fields.get("type") != "model-fields":
        return None
    return model, model_fields["fields"], definitions


def _writes_names(serializer: dict, enum_cls: type) -> bool:
    """Whether a serializer of an enum gives each member its name, which is what an enum column has already.

    Every member is asked, so this holds for any enum type's serializer, whoever wrote it. Only a
    plain function of the value is asked: one that wraps another, or that takes the model or the
    serialization's context, is not.
    """
    if serializer.get("type") != "function-plain" or serializer.get("info_arg") or serializer.get("is_field_serializer"):
        return False
    try:
        return all(serializer["function"](member) == member.name for member in enum_cls.__members__.values())
    except Exception:  # noqa: BLE001 -- a serializer that cannot take a member is not one of the enum's
        return False


def _json_serialized(cls, columns: list[_Column]) -> frozenset[str]:
    """The columns of `cls` a JSON-only serializer applies to: the field's own, or the model's, which applies to them all.

    Not a serializer that writes as text what the column has already: GatewayStruct's of the
    timestamp, and any of an enum that gives its members their names, as csp's, ccflow's and the
    gateway's do. Nor a declared column, which its transform says how to show.
    """
    from .base import GatewayStruct
    from .enum_serialization import _enum_name, _serialize_array

    try:
        model, fields, definitions = _model_schema(cls) or ({}, {}, {})
        names = [column.name for column in columns if column.kind not in ("declared", "rows") and column.name in fields]
        if _json_only(model.get("serialization") or {}):
            return frozenset(names)
        own = (GatewayStruct._serialize_timestamp, CspEnum._serialize, _enum_name, _serialize_array)

        def changes(column: _Column, serializer: dict) -> bool:
            function = serializer.get("function")
            # The serializer of an array of enums is a partial, of the enum type
            if not _json_only(serializer) or getattr(function, "func", function) in own:
                return False
            return not (column.kind == "enum" and _writes_names(serializer, column.py))

        return frozenset(
            column.name
            for column in columns
            if column.name in names and any(changes(column, serializer) for serializer in _serializers(fields[column.name]["schema"], definitions))
        )
    except Exception:  # noqa: BLE001 -- best-effort read of pydantic's internal core schema, as `_reads_like_model_dump` is
        return frozenset()


def _runs_python_serializer(schema: dict, definitions: dict) -> bool:
    """Whether a python-mode serializer can run anywhere in a field's schema, short of a nested model."""
    return any(not _json_only(serializer) for serializer in _serializers(schema, definitions))


def _changes_attribute(column: _Column, schema: dict, definitions: dict) -> bool:
    """Whether a python-mode serializer in a field's schema gives other than its column is built with from the attribute.

    Not csp's of its arrays, which gives the list that a list column is built from, nor one of an
    enum type that gives each member its name, as an enum column has it.
    """
    for serializer in _serializers(schema, definitions):
        if _json_only(serializer) or getattr(serializer.get("function"), "__module__", None) == "csp.typing":
            continue
        if column.kind == "enum" and _writes_names(serializer, column.py):
            continue
        return True
    return False


def _serializers(schema: dict, definitions: dict) -> Iterable[dict]:
    """The serializers anywhere in a field's schema, short of a nested model.

    Nested models are checked as their own struct type.
    """
    seen: set[str] = set()
    stack: list[Any] = [schema]
    while stack:
        node = stack.pop()
        if isinstance(node, list):
            stack.extend(node)
            continue
        if not isinstance(node, dict):
            continue
        kind = node.get("type")
        if kind is not None:
            if kind == "model":
                # Its own serializer, and its fields, are checked when its struct type is.
                continue
            serializer = node.get("serialization")
            if serializer is not None:
                yield serializer
            if kind == "definition-ref":
                ref = node["schema_ref"]
                if ref not in seen:
                    seen.add(ref)
                    stack.append(definitions.get(ref))
                continue
        stack.extend(value for key, value in node.items() if key not in ("serialization", "metadata", "default") and isinstance(value, (dict, list)))


class _AttributeReads(NamedTuple):
    """The columns of a struct type that are not built from the attribute as it is. The rest are."""

    #: Read through `model_dump`, as a python-mode serializer of the field changes them.
    dumped: frozenset[str]
    #: Read through a JSON-mode `model_dump`, as a JSON-only serializer of the field changes them.
    json: frozenset[str]
    #: Dict columns whose JSON text is written from the attribute: see `_raw_json_str`.
    raw_dicts: frozenset[str]


#: The column kinds a serializer of the field can apply to without the whole struct type going through `model_dump`.
_SERIALIZED_KINDS = ("scalar", "map")


#: What a dict field's schema can hold for its attribute to be worth writing as JSON text: `_raw_json_str` gives up on the rest.
_RAW_DICT_SCHEMAS = frozenset({"default", "nullable", "dict", "list", "any", "str", "int", "float", "bool", "none"})


def _schema_types(schema: dict) -> Iterable[str]:
    """The type of every schema in a field's schema; a reference is reported, not followed."""
    stack: list[Any] = [schema]
    while stack:
        node = stack.pop()
        if isinstance(node, list):
            stack.extend(node)
        elif isinstance(node, dict):
            if "type" in node:
                yield node["type"]
            stack.extend(
                value for key, value in node.items() if key not in ("serialization", "metadata", "default") and isinstance(value, (dict, list))
            )


def _attribute_reads(spec: _ArrowSpec) -> _AttributeReads | None:
    """How to read `spec.cls`'s columns to get what `model_dump` would give; None where its attributes cannot."""
    try:
        return _check_attribute_reads(spec)
    except Exception:  # noqa: BLE001 -- best-effort read of pydantic's internal core schema; any failure means the safe fallback
        # A schema this cannot read (one not yet built, or an unfamiliar shape) is left to `model_dump`.
        return None


def _check_attribute_reads(spec: _ArrowSpec) -> _AttributeReads | None:
    from .base import GatewayStruct

    cls = spec.cls
    if issubclass(cls, GatewayStruct) and cls._implicitly_unset is not GatewayStruct._implicitly_unset:
        return None
    model_schema = _model_schema(cls)
    if model_schema is None:
        return None
    model, fields, definitions = model_schema
    serializer = model.get("serialization")
    if serializer is not None and serializer.get("function") is not GatewayStruct._drop_implicitly_unset:
        return None
    dumped, json, raw_dicts = set(), set(), set()
    for column in spec.columns:
        if column.kind == "declared":
            # A declared column is read off the record, whatever the field of its name serializes as.
            continue
        field = fields.get(column.name)
        if field is None or field.get("serialization_exclude") or "serialization_exclude_if" in field:
            return None
        if column.kind == "rows":
            # A record that is not a pydantic model is read by the reader of its own type, whatever serializer the field has.
            continue
        if column.name in spec.json:
            if column.kind not in _SERIALIZED_KINDS:
                return None
            json.add(column.name)
        elif column.kind == "dict":
            if not _runs_python_serializer(field["schema"], definitions) and _RAW_DICT_SCHEMAS.issuperset(_schema_types(field["schema"])):
                raw_dicts.add(column.name)
        elif _changes_attribute(column, field["schema"], definitions):
            # Enums, text unions and structs are converted from the attribute, so none can be read through `model_dump` by itself.
            if column.kind not in _SERIALIZED_KINDS:
                return None
            dumped.add(column.name)
    return _AttributeReads(frozenset(dumped), frozenset(json), frozenset(raw_dicts))


#: Records per call of a `_rows_serializer`, which bounds the dicts alive at once: see `_AttributeColumns.arrays`.
_SERIALIZE_CHUNK = 256


def _rows_serializer(cls) -> SchemaSerializer | None:
    """A ``list[cls]`` serializer for dumping a batch in one call; None for a schema it cannot be made from.

    Without GatewayStruct's own model serializer, which calls back into Python for every record to drop
    the fields it leaves unset: `_AttributeColumns` nulls those itself.
    """
    try:
        from .base import GatewayStruct, _unwrap_copy

        schema = cls.__pydantic_core_schema__
        root, definitions = (schema["schema"], schema["definitions"]) if schema.get("type") == "definitions" else (schema, None)
        root, model = _unwrap_copy(root)
        if model.get("type") != "model":
            return None
        serializer = model.get("serialization")
        if serializer is not None:
            if serializer.get("function") is not GatewayStruct._drop_implicitly_unset:
                return None
            del model["serialization"]
        rows = core_schema.list_schema(root)
        if definitions is not None:
            rows = core_schema.definitions_schema(rows, definitions)
        return SchemaSerializer(rows, model.get("config"))
    except Exception:  # noqa: BLE001 -- best-effort read of pydantic's internal core schema; each record is dumped by itself instead
        return None


def _raw_dict_reader(name: str, raw: Callable[[Any], Any], fix: Callable[[Any], Any]) -> Callable[[Any, Any], Any]:
    """Reads a dict column's cell from the attribute, or from the record's `model_dump` where that could differ."""

    def read(value: Any, record: Any) -> Any:
        try:
            return raw(value)
        except _NeedsDump:
            dumped = record.model_dump(include={name}, by_alias=False, warnings=False).get(name)
            return None if dumped is None else fix(dumped)

    return read


class _ColumnDumps:
    """The `model_dump` values of some of a struct type's columns, for `_AttributeColumns`."""

    def __init__(self, cls: type, maybe_unset: frozenset[str], batched: bool):
        self._cls = cls
        self._maybe_unset = maybe_unset
        #: Dumps a batch in one call; None where each record is dumped by itself.
        self._serializer = _rows_serializer(cls) if batched else None

    def dump(self, records: list[Any], names: list[str], mode: str) -> dict[str, list[Any]]:
        """The `model_dump` values of the columns in `names`: from one call for the batch where it can be, or one dump per record."""
        out: dict[str, list[Any]] = {name: [] for name in names}
        if not names:
            return out
        if mode == "python" and self._serializer is not None and set(map(type, records)) <= {self._cls, type(None)}:
            return self._dump_rows(records, out)
        include = frozenset(names)
        # A JSON-only serializer is not run on a field the record leaves unset; a python-mode one is, as `model_dump` runs it.
        maybe_unset = self._maybe_unset & include if mode == "json" else frozenset()
        appends = [(name, out[name].append) for name in names]
        for record in records:
            # Dropped once its values are taken, so no dict per record outlives the loop.
            dumped = None
            if record is not None:
                wanted = include - (maybe_unset - record.__pydantic_fields_set__) if maybe_unset else include
                dumped = record.model_dump(mode=mode, include=set(wanted), by_alias=False, warnings=False) if wanted else {}
            for name, append in appends:
                append(None if dumped is None else dumped.get(name))
        return out

    def _dump_rows(self, records: list[Any], out: dict[str, list[Any]]) -> dict[str, list[Any]]:
        """`dump` in python mode for records that are all exactly the struct type, without a Python call per record."""
        present = [record for record in records if record is not None]
        include = {"__all__": set(out)}
        for start in range(0, len(present), _SERIALIZE_CHUNK):
            rows = self._serializer.to_python(present[start : start + _SERIALIZE_CHUNK], include=include, by_alias=False, warnings=False)
            for name, values in out.items():
                values.extend([row.get(name) for row in rows])
        # What GatewayStruct's serializer would have dropped, and the rows of the records that are None.
        unset = [name for name in out if name in self._maybe_unset]
        if unset:
            fields_sets = [record.__pydantic_fields_set__ for record in present]
            for name in unset:
                out[name] = [value if name in fields_set else None for value, fields_set in zip(out[name], fields_sets)]
        if len(present) != len(records):
            for name, values in out.items():
                dumped = iter(values)
                out[name] = [None if record is None else next(dumped) for record in records]
        return out


class _DumpedRows:
    """A struct type's records as `model_dump` rows, for one whose attributes could serialize differently."""

    def __init__(self, spec: _ArrowSpec, fix: Callable[[dict | None], dict | None] | None):
        self._fix = fix
        self._fill_json = _filler(spec, _json_filler)
        #: The model's own record columns are built for the batch at once. Those of the models it holds are filled row by row.
        self._rows = _rows_columns(spec)
        self._fill_rows = _filler(spec, lambda held: None if held is spec else _rows_filler(held))
        self._fill_declared = _declared_filler(spec)

    def __call__(self, items: list[Any]) -> list[dict]:
        rows = [item.model_dump(by_alias=False, warnings=False) for item in items]
        if self._fill_json is not None:
            for row, item in zip(rows, items):
                self._fill_json(row, item)
        if self._fix is not None:
            for row in rows:
                self._fix(row)
        for name, build in self._rows.items():
            built = build([getattr(item, name) for item in items]).to_pylist()
            for row, value in zip(rows, built):
                if name in row:
                    row[name] = value
        if self._fill_rows is not None:
            for row, item in zip(rows, items):
                self._fill_rows(row, item)
        if self._fill_declared is not None:
            for row, item in zip(rows, items):
                self._fill_declared(row, item)
        return rows
