import inspect
import types
from collections.abc import Callable, Container, Iterable
from dataclasses import is_dataclass
from datetime import UTC, date, datetime
from enum import Enum as PyEnum
from itertools import accumulate
from logging import getLogger
from operator import itemgetter
from typing import Annotated, Any, NamedTuple, Union, get_args, get_origin

import meteorjson
import numpy
import pyarrow
from csp import Enum as CspEnum
from csp.impl.types.container_type_normalizer import ContainerTypeNormalizer
from csp.impl.types.typing_utils import CspTypingUtils
from numpy import ndarray
from pydantic import BaseModel
from typing_extensions import TypeAliasType

from .psp_model_dump import (
    _attribute_reads,
    _AttributeReads,
    _ColumnDumps,
    _DumpedRows,
    _from_json,
    _json_serialized,
    _raw_dict_reader,
    _raw_json_str,
)

try:
    from ...csp_gateway import psp as _psp_native
except ImportError:  # pyarrow builds the same columns where the Rust extension is not built, as in the client wheel.
    _psp_native = None

__all__ = (
    "Column",
    "ExcludedColumns",
    "PspArrowEncoder",
    "PspEncoder",
    "model_metadata",
    "psp_arrow_type",
    "psp_schema",
)

log = getLogger(__name__)


def _strip_annotated(annotation: Any) -> Any:
    """Drop ``Annotated`` wrappers, including inside a union or a container.

    ``GatewayStruct._relax_required_fields`` re-homes a field's constraints into ``Annotated`` so they
    survive being made nullable, and wraps every enum, those inside a list, dict or union included,
    to serialize by name. Callers of ``model_metadata`` want the plain type -- perspective, duckdb
    and pyarrow all feed it straight into ``issubclass``.
    """
    while get_origin(annotation) is Annotated:
        annotation = get_args(annotation)[0]
    origin, args = get_origin(annotation), get_args(annotation)
    if origin in (Union, types.UnionType, list, dict, tuple, set, frozenset):
        stripped = tuple(_strip_annotated(arg) for arg in args)
        if stripped != args:
            return Union[stripped] if origin in (Union, types.UnionType) else origin[stripped]  # noqa: UP007 -- runtime values
    return annotation


def model_metadata(cls, typed: bool = False) -> dict[str, Any]:
    """The field types of a pydantic model, in the shape csp's ``Struct.metadata`` returned.

    ``typed=True`` gives the declared annotation; ``typed=False`` normalizes it the way callers
    expect -- an optional collapses to its inner type, and a list reports as ``[element_type]``.
    """
    out: dict[str, Any] = {}
    for name, field in cls.model_fields.items():
        annotation = _strip_annotated(field.annotation)
        if typed:
            out[name] = annotation
            continue
        origin = get_origin(annotation)
        if origin is not None and type(None) in get_args(annotation):
            inner = [arg for arg in get_args(annotation) if arg is not type(None)]
            annotation = inner[0] if len(inner) == 1 else annotation
            origin = get_origin(annotation)
        if origin in (list, set, frozenset, tuple):
            args = get_args(annotation)
            out[name] = [args[0]] if args else origin
        elif origin is not None:
            out[name] = origin
        else:
            out[name] = annotation
    return out


ExcludedColumns = TypeAliasType("ExcludedColumns", "set[str] | dict[str, bool | ExcludedColumns]")


def _is_excluded(field: str, excluded_columns: ExcludedColumns) -> bool | ExcludedColumns:
    if isinstance(excluded_columns, set):
        return field in excluded_columns

    return excluded_columns.get(field, False)


def _is_optional(t: type) -> bool:
    # Accept both typing.Optional[X]/typing.Union[X, None] and the PEP 604 ``X | None`` form.
    # The former have get_origin() is typing.Union; the latter is a types.UnionType.
    if get_origin(t) not in (Union, types.UnionType):
        return False
    args = list(get_args(t))
    return not (len(args) != 2 or type(None) not in args)


def _get_type_from_optional(t: type):
    args = list(get_args(t))
    args.remove(type(None))
    return args[0]


class Column(NamedTuple):
    """One column of a Perspective table, as a `PerspectiveTransforms.columns` marker declares it.

    ``type`` is a Python type as `psp_arrow_type` reads it, or a ``pyarrow.DataType`` for anything else.
    Perspective flattens the column like any other: a struct type gives dotted columns, a list type is
    subject to the table's ``list_flatten``.

    ``value`` gets the record and returns the cell, or None for a null one. The record is the live
    object, so ``value`` must not change it. Without ``value`` the attribute of the column's name is
    read, or the item of that key where the record is a dict, and a record without one has a null cell.

    ``description`` is shown by Perspective for the column, as markdown.

    In a partial update to an indexed table, a column that reads the field of its name, as one with no
    ``value`` does, is left out where the record leaves that field unset. One with a ``value`` is
    computed and sent whatever the record sets.
    """

    type: Any
    value: Callable[[Any], Any] | None = None
    description: str | None = None


def _reads_its_field(column: Column) -> bool:
    """Whether a declared column is the field of its name read another way, and so unset where that field is."""
    return column.value is None or getattr(column.value, "reads_its_field", False)


def _column_reader(name: str, column: Column) -> Callable[[Any], Any]:
    """What reads a declared column's cell off a record: its `value`, or else the attribute of its name, or item of a dict."""
    return column.value or (lambda record: record.get(name) if isinstance(record, dict) else getattr(record, name, None))


class _Column(NamedTuple):
    """One field of a struct as Perspective sees it."""

    name: str
    #: The element type for a list field, otherwise the field type.
    py: type
    is_list: bool
    #: One of "scalar", "dict", "map", "enum", "text", "struct", "rows" or "declared".
    kind: str
    #: Exclusions for the columns of a struct or rows field.
    sub_excluded: ExcludedColumns | None
    #: The key and value types of a "map" field.
    map_types: tuple[type, type] | None = None
    #: What a transform declares for a "declared" column, with its type as an Arrow type.
    declared: Column | None = None
    #: For a "rows" field, one of a record type that is not a pydantic model: the Arrow type of a record, what
    #: builds a column of them, and the descriptions of the columns inside it, as `psp_rows._builder` gives them.
    rows: tuple | None = None


def _scalar_arrow_type(py: Any) -> pyarrow.DataType | None:
    """The Arrow type of a plain scalar, or None if `py` is not one. Enums are not plain scalars."""
    if not isinstance(py, type) or issubclass(py, (PyEnum, CspEnum)):
        return None
    if issubclass(py, bool):
        return pyarrow.bool_()
    if issubclass(py, int):
        return pyarrow.int64()
    if issubclass(py, float):
        return pyarrow.float64()
    if issubclass(py, str):
        return pyarrow.string()
    if issubclass(py, datetime):
        return pyarrow.timestamp("us", tz="UTC")
    if issubclass(py, date):
        return pyarrow.date32()
    return None


def psp_arrow_type(annotation: Any) -> pyarrow.DataType | None:
    """The Arrow type the Perspective encoder gives a plain scalar or a list of them, or None for anything else.

    For declaring a `Column` from Python types. ``Optional`` and ``Annotated`` wrappers are ignored;
    enums, dicts and structs are not plain scalars.
    """
    annotation = _strip_annotated(annotation)
    if _is_optional(annotation):
        annotation = _get_type_from_optional(annotation)
    if get_origin(annotation) is list:
        args = get_args(annotation)
        element = psp_arrow_type(args[0]) if args else None
        return None if element is None else pyarrow.list_(element)
    return _scalar_arrow_type(annotation)


def _is_text_union(annotation: Any) -> bool:
    """Whether `annotation` is a union of strings and enums, with or without None, which shows as one text column."""
    annotation = _strip_annotated(annotation)
    if get_origin(annotation) not in (Union, types.UnionType):
        return False
    members = [arg for arg in get_args(annotation) if arg is not type(None)]
    return len(members) > 1 and all(isinstance(arg, type) and issubclass(arg, (str, PyEnum, CspEnum)) for arg in members)


def _text(value: Any) -> str:
    """A text union's value as text: an enum by its name, a string as is."""
    return value.name if isinstance(value, (PyEnum, CspEnum)) else str(value)


def _map_types(annotation: Any) -> tuple[type, type] | None:
    """The key and value types of a dict annotation, if both are plain scalars."""
    if _is_optional(annotation):
        annotation = _get_type_from_optional(annotation)
    args = get_args(_strip_annotated(annotation))
    if len(args) == 2 and all(_scalar_arrow_type(arg) is not None for arg in args):
        return args
    return None


def _list_element_type(cls, name: str):
    """The element type of a list or ndarray field, read off the annotation, or `str` if there is none."""
    try:
        try:
            annotation = cls.__annotations__[name]
        except KeyError:
            annotation = None
            for base in cls.__mro__[1:]:
                anns = getattr(base, "__annotations__", {})
                if name in anns:
                    annotation = anns[name]
                    break
            if annotation is None:
                raise KeyError(name)
        annotation = _strip_annotated(annotation)
        if _is_optional(annotation):
            annotation = _get_type_from_optional(annotation)
        return get_args(annotation)[0]
    except (KeyError, IndexError):
        return str


def _columns(
    cls, excluded_columns: ExcludedColumns | None, declared: dict[str, Column] | None = None, within: frozenset[type] = frozenset()
) -> list[_Column]:
    """The top level columns of a struct, in field order, after exclusions.

    A `declared` column takes the place of the field of its name, or follows the fields if there is none.
    `within` are the struct types `cls` is held in. A field of one of those, or of `cls` itself, has no
    column, as an Arrow type cannot hold itself.
    """
    from .psp_rows import _builder, is_row_type

    # Pydantic doesn't support fields that start with underscore
    schema = {k: v for k, v in model_metadata(cls, typed=False).items() if not k.startswith("_")}
    annotated = {k: v for k, v in model_metadata(cls, typed=True).items() if not k.startswith("_")}
    declared = declared or {}
    out = []
    for name, value in schema.items():
        if name in declared or _is_text_union(annotated[name]):
            if excluded_columns and _is_excluded(name, excluded_columns) is True:
                continue
            if name in declared:
                out.append(_Column(name, object, False, "declared", None, declared=declared[name]))
            else:
                out.append(_Column(name, str, False, "text", None))
            continue

        # Make sure its a type so `issubclass` calls don't fail
        if _is_optional(annotated[name]):
            inner = _get_type_from_optional(annotated[name])
            value = ContainerTypeNormalizer.normalized_type_to_actual_python_type(inner)
            if get_origin(inner) in (list, set, frozenset, tuple) and get_args(inner):
                # A list of its element, as csp gives a `list`: of the element as csp gives it, a `dict` for a `dict[str, int]`,
                # or as it was annotated where csp gives `object`, as it does for one that is optional or a union.
                element = (
                    value[0]
                    if isinstance(value, list) and value
                    else ContainerTypeNormalizer.normalized_type_to_actual_python_type(get_args(inner)[0])
                )
                value = [get_args(inner)[0] if element is object else element]

        is_list = False
        if not isinstance(value, type):
            if not isinstance(value, list):
                log.warning(f"Type is not actually a type: {name} {value}")
                continue
            value, is_list = value[0], True

        if isinstance(value, type) and issubclass(value, (list, ndarray)):
            # will be unrolled into root type
            value, is_list = _list_element_type(cls, name), True
        text_elements = False
        if is_list:
            # The elements of a list can be optional, which is a null among them, or text and enums together, which are text.
            value = _strip_annotated(value)
            if _is_optional(value):
                value = _get_type_from_optional(value)
            text_elements = _is_text_union(value)
            if text_elements:
                value = str
        if not isinstance(value, type):
            log.warning(f"Type is not actually a type: {name} {value}")
            continue

        excluded = excluded_columns and _is_excluded(name, excluded_columns)
        sub_excluded = None
        if excluded:
            if isinstance(excluded, bool) or not is_row_type(value):
                continue
            sub_excluded = excluded

        map_types = None
        if text_elements:
            kind = "text"
        elif issubclass(value, dict):
            # A dict of scalars is an Arrow map, which Perspective shows as JSON text. Any other dict is serialized here.
            map_types = None if is_list else _map_types(annotated[name])
            kind = "dict" if map_types is None else "map"
        elif issubclass(value, (PyEnum, CspEnum)):
            kind = "enum"
        elif issubclass(value, (str, int, float, bool, datetime, date)):
            kind = "scalar"
        elif issubclass(value, BaseModel):
            if value is cls or value in within:
                log.warning(f"Field holds the struct type it is in, ignoring in perspective tables: {cls.__name__}.{name}")
                continue
            kind = "struct"
        elif is_row_type(value):
            # A dataclass, csp.Struct or msgspec.Struct, read as it is wherever it is held.
            try:
                rows = _builder(value, sub_excluded, within | {cls})
            except TypeError as error:
                rows = None
                log.warning(f"Type {value} has no perspective conversion, ignoring in perspective tables: {cls.__name__}.{name}: {error}")
            else:
                if rows is None or not rows[0].num_fields:
                    # One that holds the struct type it is in, or that has no field with a column: a struct of no fields
                    # would be no column, and a list of them would still make a row for each.
                    log.warning(f"Field has no columns of its own, ignoring in perspective tables: {cls.__name__}.{name}")
                    rows = None
            if rows is not None:
                rows = (rows[0], _lenient(rows[1], rows[0], f"{cls.__name__}.{name}"), rows[2])
                out.append(_Column(name, value, is_list, "rows", sub_excluded, rows=rows))
            continue
        else:
            log.warning(f"Type {value} on has no perspective conversion, ignoring in perspective tables: {cls.__name__}.{name}")
            continue
        out.append(_Column(name, value, is_list, kind, sub_excluded, map_types))
    out.extend(
        _Column(name, object, False, "declared", None, declared=column)
        for name, column in declared.items()
        if name not in schema and not (excluded_columns and _is_excluded(name, excluded_columns) is True)
    )
    return out


def _lenient(build: Callable[[list], pyarrow.Array], arrow_type: pyarrow.DataType, label: str) -> Callable[[list], pyarrow.Array]:
    """`build`, giving a null for every record where it cannot build a column from them.

    For the records a model holds that are not pydantic models. Nothing validates what one of those
    holds, and one value of another type than its field's would otherwise lose the batch for every
    column of the model.
    """
    warned = False

    def lenient(values: list) -> pyarrow.Array:
        nonlocal warned
        try:
            return build(values)
        except (TypeError, AttributeError, ValueError, OverflowError, pyarrow.ArrowException) as error:
            if not warned:
                warned = True
                log.warning(f"Perspective shows {label} as null where its records do not hold the types of their fields: {error}")
            return pyarrow.nulls(len(values), type=arrow_type)

    return lenient


def _arrow_psp_schema(name: str, arrow_type: pyarrow.DataType, out: dict[str, type]) -> None:
    """The flattened perspective schema of one Arrow column, as `psp_schema` gives it for a field of that type."""
    if pyarrow.types.is_struct(arrow_type):
        for i in range(arrow_type.num_fields):
            field = arrow_type.field(i)
            _arrow_psp_schema(f"{name}.{field.name}", field.type, out)
    elif pyarrow.types.is_list(arrow_type) or pyarrow.types.is_large_list(arrow_type):
        _arrow_psp_schema(name, arrow_type.value_type, out)
    elif pyarrow.types.is_boolean(arrow_type):
        out[name] = bool
    elif pyarrow.types.is_integer(arrow_type):
        out[name] = int
    elif pyarrow.types.is_floating(arrow_type):
        out[name] = float
    elif pyarrow.types.is_timestamp(arrow_type):
        out[name] = datetime
    elif pyarrow.types.is_date(arrow_type):
        out[name] = date
    else:
        out[name] = str


def _column_descriptions(
    cls, excluded_columns: ExcludedColumns | None, declared: dict[str, Column] | None = None, within: frozenset[type] = frozenset()
) -> dict[str, dict[str, str]]:
    """Each column's `Field(description=...)`, by the name `psp_schema` gives the column."""
    out = {}
    for column in _columns(cls, excluded_columns, declared, within):
        if column.kind == "struct":
            for name, description in _column_descriptions(column.py, column.sub_excluded, None, within | {cls}).items():
                out[f"{column.name}.{name}"] = description
        elif column.kind == "rows":
            out.update({f"{column.name}.{name}": {"description": description} for name, description in column.rows[2].items()})
        elif description := _column_description(cls, column):
            out[column.name] = {"description": description}
    return out


def _column_description(cls, column: _Column) -> str | None:
    """A column's description: its `Column`'s where it is declared with one, else its field's.

    None for a declared column Perspective flattens into others, as a table has no column of its name to describe.
    """
    if column.declared is not None:
        if _is_flattened(column.declared.type):
            return None
        if column.declared.description:
            return column.declared.description
    field = cls.model_fields.get(column.name)
    return field.description if field is not None else None


def _is_flattened(arrow_type: pyarrow.DataType) -> bool:
    """Whether Perspective shows a column of `arrow_type` as dotted columns of its own, in place of one of its name."""
    while pyarrow.types.is_list(arrow_type) or pyarrow.types.is_large_list(arrow_type):
        arrow_type = arrow_type.value_type
    return pyarrow.types.is_struct(arrow_type)


def _class_description(cls) -> dict[str, Any]:
    """Perspective's metadata of a table of `cls` from the class alone: its own docstring, as the table's description."""
    doc = cls.__dict__.get("__doc__")
    # Not a builtin's, nor the signature a dataclass with no docstring is given as one.
    if not doc or cls.__module__ == "builtins" or (is_dataclass(cls) and doc == cls.__name__ + str(inspect.signature(cls)).replace(" -> None", "")):
        return {}
    return {"description": inspect.cleandoc(doc)}


def psp_metadata(cls, excluded_columns: ExcludedColumns | None = None, declared: dict[str, Column] | None = None) -> dict[str, Any]:
    """Perspective's metadata for a table of `cls`, which its viewer shows and its agent reads.

    The class's own docstring describes the table, and each field's `Field(description=...)`, or
    declared `Column`'s description, its column, named as `psp_schema` names it: those of a struct field, or of the structs in a list,
    under the field's dotted name. Both are markdown. A class or field that says nothing is left out.

    Args:
        excluded_columns: Columns to exclude, as given to the encoder.
        declared: The columns a transform declares, as given to the encoder.
    """
    metadata = _class_description(cls)
    columns = _column_descriptions(cls, excluded_columns, declared)
    if columns:
        metadata["columns"] = columns
    return metadata


def psp_schema(
    cls, excluded_columns: ExcludedColumns | None = None, declared: dict[str, Column] | None = None, within: frozenset[type] = frozenset()
) -> dict[str, type]:
    """Returns the flattened perspective schema for a class.

    Structs become dotted column names, lists become their element type, enums, dicts, maps and unions of
    strings and enums become `str`, and declared columns follow their `Column.type`.

    Args:
        excluded_columns: Columns to exclude from the schema.
        declared: The columns a transform declares, with their types as Arrow types.
        within: The struct types `cls` is held in: see `_columns`.
    """
    out: dict[str, type] = {}
    for column in _columns(cls, excluded_columns, declared, within):
        if column.kind == "struct":
            for key, value in psp_schema(column.py, column.sub_excluded, None, within | {cls}).items():
                out[f"{column.name}.{key}"] = value
        elif column.kind == "declared":
            _arrow_psp_schema(column.name, column.declared.type, out)
        elif column.kind == "rows":
            _arrow_psp_schema(column.name, column.rows[0], out)
        elif column.kind in ("dict", "map", "enum", "text"):
            out[column.name] = str
        else:
            out[column.name] = column.py
    return out


def _json_str(value: Any) -> str:
    return meteorjson.dumps(value, default=str, option=meteorjson.OPT_NON_STR_KEYS).decode()


def _enum_name(enum_cls: type) -> Callable[[Any], str]:
    def convert(value):
        if isinstance(value, (PyEnum, CspEnum)):
            return value.name
        # csp enums subclass int, so a numpy object array of them can hand back the bare value.
        if isinstance(value, int) and not isinstance(value, bool):
            try:
                return enum_cls(value).name
            except ValueError:
                log.warning(f"{value} is not a {enum_cls.__name__}, leaving it as is")
        return str(value)

    return convert


def _struct_fixer(fixers: dict[str, Callable[[Any], Any]]) -> Callable[[dict | None], dict | None]:
    def fix(row):
        if row is not None:
            for name, fn in fixers.items():
                value = row.get(name)
                if value is not None:
                    row[name] = fn(value)
        return row

    return fix


def _list_fixer(element: Callable[[Any], Any] | None) -> Callable[[Any], list]:
    def fix(value):
        if isinstance(value, ndarray):
            value = value.tolist()
        elif not isinstance(value, list):
            value = list(value)
        return [element(v) if v is not None else None for v in value] if element else value

    return fix


class _ArrowSpec(NamedTuple):
    #: The struct type the spec describes.
    cls: type
    columns: list[_Column]
    fields: list[pyarrow.Field]
    fixers: dict[str, Callable[[Any], Any]]
    #: The spec of each struct column, by column name.
    nested: dict[str, "_ArrowSpec"]
    #: The columns a JSON-only serializer applies to, which are read from a JSON-mode dump: see `_json_serialized`.
    json: frozenset[str] = frozenset()


def _arrow_spec(
    cls, excluded_columns: ExcludedColumns | None, declared: dict[str, Column] | None = None, within: frozenset[type] = frozenset()
) -> _ArrowSpec:
    columns = _columns(cls, excluded_columns, declared, within)
    spec = _ArrowSpec(cls, columns, [], {}, {}, _json_serialized(cls, columns))
    for column in spec.columns:
        fix = None
        if column.kind == "struct":
            sub = _arrow_spec(column.py, column.sub_excluded, None, within | {cls})
            spec.nested[column.name] = sub
            arrow_type = pyarrow.struct(sub.fields)
            fix = _struct_fixer(sub.fixers) if sub.fixers else None
        elif column.kind == "map":
            arrow_type = pyarrow.map_(*(_scalar_arrow_type(t) for t in column.map_types))
            if _holds_timestamp(arrow_type):
                fix = _utc_within
        elif column.kind == "dict":
            arrow_type, fix = pyarrow.string(), _json_str
        elif column.kind == "enum":
            arrow_type, fix = pyarrow.string(), _enum_name(column.py)
        elif column.kind == "text":
            arrow_type, fix = pyarrow.string(), _text
        elif column.kind == "declared":
            # A declared column is read off the record, which a dumped row is not: see `_declared_filler`.
            arrow_type = column.declared.type
        elif column.kind == "rows":
            # As is a record that is not a pydantic model: see `_rows_filler`.
            arrow_type = column.rows[0]
        else:
            arrow_type = _scalar_arrow_type(column.py)
            if pyarrow.types.is_timestamp(arrow_type):
                # For the rows `model_dump` gives, which pyarrow builds a table of as they are: see `_utc`.
                fix = _utc
        if column.is_list:
            arrow_type, fix = pyarrow.list_(arrow_type), _list_fixer(fix)
        spec.fields.append(pyarrow.field(column.name, arrow_type))
        if fix is not None:
            spec.fixers[column.name] = fix
    return spec


def _field_annotation(cls, name: str) -> Any:
    annotation = _strip_annotated(cls.model_fields[name].annotation)
    return _get_type_from_optional(annotation) if _is_optional(annotation) else annotation


def _is_numpy_field(cls, name: str) -> bool:
    return CspTypingUtils.is_numpy_array_type(_field_annotation(cls, name))


_Builder = Callable[[list[Any]], pyarrow.Array]


def _utc(value: Any) -> Any:
    """A datetime with an offset as the same moment in UTC, and any other value as it is.

    pyarrow reads a datetime's fields and takes its offset off them, unless PYARROW_IGNORE_TIMEZONE is
    set in the environment, when it reads the fields alone. Libraries set that for the whole process
    as they are imported, as pandera does. In UTC the fields are the moment either way.
    """
    if isinstance(value, datetime) and value.tzinfo is not None and value.utcoffset() is not None:
        try:
            return value.astimezone(UTC)
        except OverflowError:
            # At the edge of what a datetime holds, where the moment in UTC is beyond it: as it is, for pyarrow to take.
            return value
    return value


def _utc_within(value: Any) -> Any:
    """`_utc` of a value and of those it holds: the items of a dict, list or tuple."""
    if isinstance(value, dict):
        return {key: _utc_within(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_utc_within(item) for item in value]
    return _utc(value)


def _holds_timestamp(arrow_type: pyarrow.DataType) -> bool:
    """Whether an Arrow type is a timestamp or holds one, in a list, a struct or a map."""
    if pyarrow.types.is_timestamp(arrow_type):
        return True
    if pyarrow.types.is_map(arrow_type):
        return _holds_timestamp(arrow_type.key_type) or _holds_timestamp(arrow_type.item_type)
    if pyarrow.types.is_list(arrow_type) or pyarrow.types.is_large_list(arrow_type):
        return _holds_timestamp(arrow_type.value_type)
    if pyarrow.types.is_struct(arrow_type):
        return any(_holds_timestamp(arrow_type.field(i).type) for i in range(arrow_type.num_fields))
    return False


def _array_builder(arrow_type: pyarrow.DataType) -> _Builder:
    if pyarrow.types.is_timestamp(arrow_type):
        return lambda values: pyarrow.array(list(map(_utc, values)), type=arrow_type)
    if _holds_timestamp(arrow_type):
        return lambda values: pyarrow.array(list(map(_utc_within, values)), type=arrow_type)
    return lambda values: pyarrow.array(values, type=arrow_type)


def _enum_builder(enum_cls: type) -> _Builder:
    name = _enum_name(enum_cls)
    return lambda values: pyarrow.array([None if value is None else name(value) for value in values], type=pyarrow.string())


def _text_builder(values: list[Any]) -> pyarrow.Array:
    return pyarrow.array([None if value is None else _text(value) for value in values], type=pyarrow.string())


def _struct_builder(columns: "_AttributeColumns", arrow_type: pyarrow.StructType) -> _Builder:
    fields = [arrow_type.field(i) for i in range(arrow_type.num_fields)]

    def build(values: list[Any]) -> pyarrow.Array:
        nulls = [value is None for value in values]
        if not fields:
            return pyarrow.array([None if null else {} for null in nulls], type=arrow_type)
        mask = pyarrow.array(nulls) if any(nulls) else None
        return pyarrow.StructArray.from_arrays(columns.arrays(values), fields=fields, mask=mask)

    return build


def _list_builder(element: _Builder, arrow_type: pyarrow.ListType, numpy_values: bool) -> _Builder:
    value_type = arrow_type.value_type
    numeric = pyarrow.types.is_integer(value_type) or pyarrow.types.is_floating(value_type) or pyarrow.types.is_boolean(value_type)

    def build(values: list[Any]) -> pyarrow.Array:
        nulls = [value is None for value in values]
        if numpy_values and numeric and all(null or (isinstance(value, ndarray) and value.ndim == 1) for value, null in zip(values, nulls)):
            # Concatenated natively, without a Python object per element.
            arrays = [value for value in values if value is not None]
            flat = pyarrow.array(numpy.concatenate(arrays), type=value_type) if arrays else pyarrow.array([], type=value_type)
            lengths = [0 if value is None else len(value) for value in values]
        else:
            items: list[Any] = []
            lengths = []
            for value in values:
                if value is None:
                    lengths.append(0)
                    continue
                sequence = value.tolist() if isinstance(value, ndarray) else value if isinstance(value, list) else list(value)
                items.extend(sequence)
                lengths.append(len(sequence))
            flat = element(items)
        offsets = pyarrow.array([0, *accumulate(lengths)], type=pyarrow.int32())
        mask = pyarrow.array(nulls) if any(nulls) else None
        return pyarrow.ListArray.from_arrays(offsets, flat, type=arrow_type, mask=mask)

    return build


def _native_kinds() -> dict[pyarrow.DataType, int]:
    if _psp_native is None:
        return {}
    return {
        pyarrow.float64(): _psp_native.FLOAT64,
        pyarrow.int64(): _psp_native.INT64,
        pyarrow.bool_(): _psp_native.BOOL,
        pyarrow.string(): _psp_native.STRING,
        pyarrow.timestamp("us", tz="UTC"): _psp_native.TIMESTAMP,
        pyarrow.date32(): _psp_native.DATE,
    }


#: The scalar column types `_psp_native` reads.
_NATIVE_KINDS = _native_kinds()


def _native_column(column: _Column, arrow_type: pyarrow.DataType, check_unset: bool) -> tuple | None:
    """What `_psp_native.extract` takes for a column it can read, or None for one pyarrow has to build."""
    if _psp_native is None or column.is_list:
        return None
    if column.kind == "enum":
        try:
            members = tuple(column.py)
        except TypeError:
            return None
        names = tuple(member.name for member in members)
        if not all(type(name) is str for name in names):
            return None
        return (column.name, _psp_native.ENUM, check_unset, members, names)
    if column.kind == "scalar" and arrow_type in _NATIVE_KINDS:
        return (column.name, _NATIVE_KINDS[arrow_type], check_unset, (), ())
    return None


def _native_array(arrow_type: pyarrow.DataType, rows: int, validity: bytes | None, data: bytes, text: bytes | None, nulls: int) -> pyarrow.Array:
    buffers = [None if validity is None else pyarrow.py_buffer(validity), pyarrow.py_buffer(data)]
    if text is not None:
        buffers.append(pyarrow.py_buffer(text))
    return pyarrow.Array.from_buffers(arrow_type, rows, buffers, null_count=nulls)


class _AttributeColumns:
    """Builds the Arrow columns of a struct type straight from its instances' attributes."""

    def __init__(self, spec: _ArrowSpec, builders: list[_Builder], reads: _AttributeReads):
        self._cls = spec.cls
        self._names = [column.name for column in spec.columns]
        self._builders = builders
        self._getters = {name: itemgetter(name) for name in self._names}
        #: What a None record reads as: a null in every column.
        self._null_row = dict.fromkeys(self._names)
        #: What reads each declared column off a record.
        self._declared = {column.name: _column_reader(column.name, column.declared) for column in spec.columns if column.kind == "declared"}
        #: Dict columns whose JSON text is written from the attribute.
        self._raw_dicts = {
            column.name: _raw_dict_reader(column.name, _list_fixer(_raw_json_str) if column.is_list else _raw_json_str, spec.fixers[column.name])
            for column in spec.columns
            if column.name in reads.raw_dicts
        }
        #: Columns read through `model_dump`, so the field's serializers apply: the other dict columns, and serialized columns.
        self._dumped = {
            column.name: spec.fixers.get(column.name)
            for column in spec.columns
            if column.name in reads.dumped or (column.kind == "dict" and column.name not in self._raw_dicts)
        }
        #: Columns read through a JSON-mode `model_dump`, with what turns the JSON value into the column's.
        self._json = {
            column.name: (_from_json(field.type), spec.fixers.get(column.name))
            for column, field in zip(spec.columns, spec.fields)
            if column.name in reads.json
        }
        maybe_unset = getattr(spec.cls, "_maybe_unset_fields", None)
        # A declared column that reads its field is left out of a partial batch with it. Any other is computed whatever the record sets.
        computed = {column.name for column in spec.columns if column.kind == "declared" and not _reads_its_field(column.declared)}
        self._maybe_unset = frozenset(maybe_unset()) & set(self._names) - computed if maybe_unset is not None else frozenset()
        #: The columns `_psp_native` reads, as it takes them, and their Arrow types.
        self._native = tuple(
            native
            for column, field in zip(spec.columns, spec.fields)
            if column.name not in self._dumped
            and column.name not in self._json
            and (native := _native_column(column, field.type, column.name in self._maybe_unset)) is not None
        )
        self._native_types = {field.name: field.type for field in spec.fields}
        self._dumps = _ColumnDumps(spec.cls, self._maybe_unset, batched=bool(self._dumped))
        self._extract = _psp_native.extract if self._native else None

    def describe(self) -> str:
        """How the columns are read, for a log: how many natively, and which through the dumps that cost more."""
        parts = [f"arrow encoder, ({len(self._native)} of {len(self._names)} native)"]
        if self._dumped:
            parts.append(f"columns through model_dump: {', '.join(self._dumped)}")
        if self._json:
            parts.append(f"records through model_dump: {', '.join(self._json)}")
        return "; ".join(parts)

    def unset(self, record: Any) -> frozenset[str]:
        """The columns `record` leaves unset, which `model_dump` would leave out of it."""
        return self._maybe_unset - record.__pydantic_fields_set__

    def arrays(self, records: list[Any], without: Container[str] = ()) -> list[pyarrow.Array]:
        """One array per column, less those named in `without`; a `None` record is a null row of every column."""
        native = self._native_arrays(records, without)
        dumped = self._dumps.dump(records, [name for name in self._dumped if name not in without], "python") if self._dumped else {}
        json = self._dumps.dump(records, [name for name in self._json if name not in without], "json") if self._json else {}
        values_of = self._reader(records)
        out = []
        for name, build in zip(self._names, self._builders):
            if name in without:
                continue
            if name in native:
                out.append(native[name])
                continue
            if name in dumped:
                values, fix = dumped[name], self._dumped[name]
            elif name in json:
                convert, fix = self._json[name]
                values = [convert(value) for value in json[name]]
            elif name in self._declared:
                read = self._declared[name]
                values = [None if record is None else read(record) for record in records]
                try:
                    out.append(build(values))
                except pyarrow.ArrowException as error:
                    raise TypeError(f"Column {name!r} of {self._cls.__name__} does not hold its declared type: {error}") from error
                continue
            else:
                values, fix = values_of(name), None
                if name in self._raw_dicts:
                    read = self._raw_dicts[name]
                    values = [None if value is None else read(value, record) for value, record in zip(values, records)]
            if fix is not None:
                values = [None if value is None else fix(value) for value in values]
            out.append(build(values))
        return out

    def _reader(self, records: list[Any]) -> Callable[[str], list[Any]]:
        """Reads a column's attribute off every record, as a null where GatewayStruct's serializer would drop the field."""
        maybe_unset = self._maybe_unset
        read = None

        def values_of(name: str) -> list[Any]:
            nonlocal read
            if read is None:
                # Not until a column needs them: `_psp_native` may have read every column.
                read = self._fields(records)
            fields, fields_sets = read
            if fields_sets is not None and name in maybe_unset:
                return [values[name] if name in fields_set else None for values, fields_set in zip(fields, fields_sets)]
            return list(map(self._getters[name], fields))

        return values_of

    def _fields(self, records: list[Any]) -> tuple[list[dict], list[Container[str]] | None]:
        """Each record's fields and, where any record leaves a field unset, each record's set fields."""
        null_row, maybe_unset = self._null_row, self._maybe_unset
        fields = [null_row if record is None else record.__dict__ for record in records]
        # GatewayStruct's serializer drops fields that were never set and have no declared default: those
        # `_implicitly_unset` reports, `_maybe_unset_fields()` less the fields set. A batch whose records set
        # them all, which is checked without a Python call per record, needs no look at each cell.
        if not maybe_unset:
            return fields, None
        fields_sets = [maybe_unset if record is None else record.__pydantic_fields_set__ for record in records]
        return fields, None if all(map(maybe_unset.issubset, fields_sets)) else fields_sets

    def _native_arrays(self, records: list[Any], without: Container[str]) -> dict[str, pyarrow.Array]:
        """The columns `_psp_native` reads, by name; none where a value is not exactly its column's type."""
        columns = tuple(column for column in self._native if column[0] not in without) if without else self._native
        if not columns:
            return {}
        buffers = self._extract(records, columns)
        if buffers is None:
            return {}
        rows = len(records)
        return {column[0]: _native_array(self._native_types[column[0]], rows, *buffer) for column, buffer in zip(columns, buffers)}


def _attribute_columns(spec: _ArrowSpec) -> _AttributeColumns | None:
    """The attribute reader for `spec`, or None where it could differ from `model_dump`."""
    reads = _attribute_reads(spec)
    if reads is None:
        return None
    builders = []
    for column, field in zip(spec.columns, spec.fields):
        arrow_type = field.type
        if column.kind in ("dict", "declared") or column.name in reads.dumped or column.name in reads.json:
            builders.append(_array_builder(arrow_type))
            continue
        element_type = arrow_type.value_type if column.is_list else arrow_type
        if column.kind == "struct":
            nested = _attribute_columns(spec.nested[column.name])
            if nested is None:
                return None
            element = _struct_builder(nested, element_type)
        elif column.kind == "rows":
            element = column.rows[1]
        elif column.kind == "enum":
            element = _enum_builder(column.py)
        elif column.kind == "text":
            element = _text_builder
        else:
            element = _array_builder(element_type)
        builders.append(_list_builder(element, arrow_type, _is_numpy_field(spec.cls, column.name)) if column.is_list else element)
    return _AttributeColumns(spec, builders, reads)


#: Records per call of `_AttributeColumns.arrays`. `_psp_native` holds the GIL for a whole call, and the csp engine thread needs it to tick.
_ENCODE_CHUNK = 5_000


class PspEncoder:
    """What `MountPerspectiveTables` feeds a table from: an Arrow schema, and the records of a batch as a table of it.

    A subclass sets ``cls``, the type of its records, and ``schema``, and gives `encode`.
    """

    cls: type
    schema: pyarrow.Schema

    def describe(self) -> str:
        """How records are read, for a log."""
        return type(self).__name__

    def metadata(self) -> dict[str, Any]:
        """What Perspective is told of a table of these rows: by default the class docstring, as its description."""
        return _class_description(self.cls)

    def empty_ipc(self) -> bytes:
        """An Arrow IPC stream of the schema with no rows, which creates a Perspective table of these rows."""
        out = pyarrow.BufferOutputStream()
        with pyarrow.RecordBatchStreamWriter(out, self.schema):
            pass
        return out.getvalue().to_pybytes()

    def encode(self, items: Iterable[Any], partial: bool = False) -> pyarrow.Table:
        raise NotImplementedError

    def encode_ipc(self, items: Iterable[Any], partial: bool = False) -> bytes:
        """`encode` as an Arrow IPC stream, which Perspective takes as is, so one batch can update several tables."""
        table = self.encode(items, partial)
        out = pyarrow.BufferOutputStream()
        with pyarrow.RecordBatchStreamWriter(out, table.schema) as writer:
            writer.write_table(table)
        return out.getvalue().to_pybytes()


class PspArrowEncoder(PspEncoder):
    """Turns structs into an Arrow table that Perspective flattens itself.

    The Arrow schema keeps nested structs, lists and maps nested. Perspective explodes structs and
    lists into dotted columns and rows on ingest, in native code, and shows maps as JSON text, so the
    only work left here is the few values Arrow has no type for: enums become their names, and dicts
    that are not a map of scalars become JSON strings.

    Columns are built straight from the structs' attributes where that gives what `model_dump` would,
    which avoids a Python dict per record, and natively where `_psp_native` is built. A scalar column with
    a pydantic serializer of its own is the only one dumped, in one call for the batch; a JSON-only one
    costs a JSON-mode `model_dump` per record. A struct type with a serializer on the model, or on a
    struct, enum or dict field, goes through `model_dump` whole, as does one holding such a struct type.

    A struct can leave fields unset. `encode` gives those a null in every row by default. With
    `partial` it leaves out the columns the first item leaves unset instead, taking the first item
    to set every field the batch does: an indexed table keeps a row's value only for a column the
    update does not carry, and writes a null as a null.

    `columns` are those a `PerspectiveTransforms` marker declares, with their types as Arrow types. Each
    is read off the record by its `Column.value`, whatever path the other columns take. One that reads
    its field is left out of a partial batch where the first item leaves that field unset: see `Column`.
    """

    def __init__(self, cls: type, excluded_columns: ExcludedColumns | None = None, columns: dict[str, Column] | None = None):
        spec = _arrow_spec(cls, excluded_columns, columns)
        self.cls = cls
        self._excluded_columns = excluded_columns
        self._columns = columns
        self.schema = pyarrow.schema(spec.fields)
        self._dumped_rows = _DumpedRows(spec, _struct_fixer(spec.fixers) if spec.fixers else None)
        self._attributes = _attribute_columns(spec)
        self._warned_of_dropped = False

    def describe(self) -> str:
        """Which path records take, for a log: the fast one, with the columns that cost more, or the slow one."""
        if self._attributes is None:
            return "slow path, every record through model_dump"
        return self._attributes.describe()

    def metadata(self) -> dict[str, Any]:
        """What Perspective is told of the table: see `psp_metadata`."""
        return psp_metadata(self.cls, self._excluded_columns, self._columns)

    def encode(self, items: Iterable[Any], partial: bool = False) -> pyarrow.Table:
        items = list(items)
        if self._attributes is None:
            return self._encode_dumped(items, partial)
        # Of the first record there is: a None among them is a row of nulls, and sets no field.
        first = next((item for item in items if item is not None), None) if partial else None
        unset = self._attributes.unset(first) if first is not None else ()
        if unset and not self._warned_of_dropped:
            self._warn_of_dropped(unset, (item.__pydantic_fields_set__ for item in items if item is not None))
        schema = self._without(unset)
        if len(items) <= _ENCODE_CHUNK:
            return pyarrow.Table.from_arrays(self._attributes.arrays(items, unset), schema=schema)
        chunks = [self._attributes.arrays(items[start : start + _ENCODE_CHUNK], unset) for start in range(0, len(items), _ENCODE_CHUNK)]
        return pyarrow.Table.from_arrays([pyarrow.chunked_array(column) for column in zip(*chunks)], schema=schema)

    def _warn_of_dropped(self, unset: frozenset[str] | set[str], fields_set: Iterable[Iterable[str]]) -> None:
        """Warn, once for this encoder, where a partial batch drops a field its first item leaves unset and a later one sets."""
        dropped = next((unset.intersection(fields) for fields in fields_set if not unset.isdisjoint(fields)), None)
        if dropped:
            self._warned_of_dropped = True
            log.warning(
                f"Perspective update of {self.cls.__name__} dropped {sorted(dropped)}: the first record of the batch left them unset, "
                "and the batch is sent with the fields its first record sets. Later drops are not logged."
            )

    def _without(self, unset: Container[str]) -> pyarrow.Schema:
        return pyarrow.schema([field for field in self.schema if field.name not in unset]) if unset else self.schema

    def _encode_dumped(self, items: list[Any], partial: bool = False) -> pyarrow.Table:
        """Encode through `model_dump`, for struct types whose attributes could serialize differently."""
        dumped = self._dumped_rows([item for item in items if item is not None])
        first = dumped[0] if partial and dumped else None
        unset = set(self.schema.names).difference(first) if first is not None else ()
        if unset and not self._warned_of_dropped:
            self._warn_of_dropped(unset, dumped)
        # A None among the records is a row of nulls, as it is where the attributes are read.
        present = iter(dumped)
        rows = [{} if item is None else next(present) for item in items]
        return pyarrow.Table.from_pylist(rows, schema=self._without(unset))
