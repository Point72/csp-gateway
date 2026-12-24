"""Perspective rows of record types that are not pydantic models.

Dataclasses, `csp.Struct` and `msgspec.Struct` types have fields to read the columns from. Any other
type has only the columns a `PerspectiveTransforms` marker declares for it.
"""

import dataclasses
import sys
import typing
from collections.abc import Callable, Container, Iterable
from enum import Enum as PyEnum
from logging import getLogger
from typing import Any, get_args, get_origin

import pyarrow
from csp import Enum as CspEnum, Struct as CspStruct
from csp.impl.types.typing_utils import CspTypingUtils
from pydantic import BaseModel

from . import psp as _psp
from .psp import (
    Column,
    ExcludedColumns,
    PspEncoder,
    _array_builder,
    _Builder,
    _class_description,
    _Column,
    _column_reader,
    _enum_builder,
    _get_type_from_optional,
    _is_excluded,
    _is_flattened,
    _is_optional,
    _is_text_union,
    _json_str,
    _list_builder,
    _map_types,
    _native_array,
    _native_column,
    _reads_its_field,
    _scalar_arrow_type,
    _strip_annotated,
    _struct_builder,
    _text_builder,
    model_metadata,
)
from .psp_model_dump import _DumpedRows

__all__ = (
    "PspRowsEncoder",
    "is_row_type",
    "row_fields",
)

log = getLogger(__name__)

_SEQUENCES = (list, set, frozenset, tuple)


def is_row_type(cls: Any) -> bool:
    """Whether `row_fields` reads the fields of `cls`, without reading them: annotations that cannot be resolved do not matter here."""
    if not isinstance(cls, type):
        return False
    if issubclass(cls, (BaseModel, CspStruct)) or dataclasses.is_dataclass(cls):
        return True
    msgspec = sys.modules.get("msgspec")
    return msgspec is not None and issubclass(cls, msgspec.Struct)


def row_fields(cls: Any) -> dict[str, Any] | None:
    """The annotation of each field of a record type, by name, or None for a type whose fields cannot be read.

    Read for pydantic models, dataclasses, `csp.Struct` types and, where msgspec is imported, `msgspec.Struct` types.
    """
    if not isinstance(cls, type):
        return None
    if issubclass(cls, BaseModel):
        return model_metadata(cls, typed=True)
    if issubclass(cls, CspStruct):
        return dict(cls.metadata(typed=True))
    if dataclasses.is_dataclass(cls):
        try:
            hints = typing.get_type_hints(cls, include_extras=True)
        except NameError as error:
            raise TypeError(f"The annotations of {cls.__name__} cannot be resolved: {error}") from error
        return {field.name: hints[field.name] for field in dataclasses.fields(cls)}
    # Not imported here: a msgspec.Struct type can only reach this once msgspec is.
    msgspec = sys.modules.get("msgspec")
    if msgspec is not None and issubclass(cls, msgspec.Struct):
        return {field.name: field.type for field in msgspec.structs.fields(cls)}
    return None


def _field_descriptions(cls: type) -> dict[str, str]:
    """The description of each field of a record type that has one, by name.

    From a pydantic field's or a dataclass field's ``description``, the latter in its ``metadata``, and from
    anything in a field's ``Annotated`` metadata that has one, as ``msgspec.Meta`` and pydantic's ``Field`` do.
    """
    out = {}
    if issubclass(cls, BaseModel):
        out.update({name: field.description for name, field in cls.model_fields.items() if field.description})
    elif dataclasses.is_dataclass(cls):
        out.update({field.name: field.metadata["description"] for field in dataclasses.fields(cls) if field.metadata.get("description")})
    for name, annotation in (row_fields(cls) or {}).items():
        if name not in out and (description := _annotated_description(annotation)):
            out[name] = description
    return out


def _annotated_description(annotation: Any) -> str | None:
    """The first description in the ``Annotated`` metadata of an annotation, or of what it is an ``Optional`` or a union of."""
    if get_origin(annotation) is typing.Annotated:
        for meta in get_args(annotation)[1:]:
            if isinstance(getattr(meta, "description", None), str):
                return meta.description
        return _annotated_description(get_args(annotation)[0])
    if _is_optional(annotation):
        return _annotated_description(_get_type_from_optional(annotation))
    return None


def _json_builder(values: list[Any]) -> pyarrow.Array:
    return pyarrow.array([None if value is None else _json_str(value) for value in values], type=pyarrow.string())


def _element(annotation: Any) -> tuple[Any, bool] | None:
    """The element annotation of a list-like annotation and whether it holds numpy arrays, or None for another annotation."""
    if CspTypingUtils.is_numpy_array_type(annotation):
        return get_args(annotation)[0], True
    if isinstance(annotation, list) and len(annotation) == 1:
        # csp's own way to write a list of a type, which `csp.Struct.metadata` gives back as written.
        return annotation[0], False
    if get_origin(annotation) in _SEQUENCES or annotation in _SEQUENCES:
        args = get_args(annotation)
        return (args[0] if args else str), False
    return None


def _plain(annotation: Any) -> Any:
    """`annotation` without ``Annotated`` or ``Optional`` around it."""
    annotation = _strip_annotated(annotation)
    return _get_type_from_optional(annotation) if _is_optional(annotation) else annotation


def _builder(
    annotation: Any, excluded: ExcludedColumns | None, within: frozenset[type] = frozenset()
) -> tuple[pyarrow.DataType, _Builder, dict[str, str]] | None:
    """The Arrow type of a field, what builds its column from the values of a batch, and the descriptions of the
    columns inside it by name, or None for a field with no column.

    `excluded` are the exclusions inside the field, which only a struct field can have. `within` are the
    record types the field is nested in: one that holds itself has no column for that field, as an Arrow
    type cannot.
    """
    if _is_text_union(annotation):
        return None if excluded else (pyarrow.string(), _text_builder, {})
    annotation = _plain(annotation)
    element = _element(annotation)
    if element is not None:
        built = _builder(element[0], excluded, within)
        if built is None:
            return None
        arrow_type = pyarrow.list_(built[0])
        return arrow_type, _list_builder(built[1], arrow_type, element[1]), built[2]
    if isinstance(annotation, type) and issubclass(annotation, BaseModel):
        return None if annotation in within else _model_builder(annotation, excluded, within)
    if isinstance(annotation, type) and row_fields(annotation) is not None:
        if annotation in within:
            return None
        columns = _RowColumns(annotation, excluded, None, within)
        arrow_type = pyarrow.struct(columns.fields)
        return arrow_type, _struct_builder(columns, arrow_type), columns.described
    if excluded:
        return None
    if get_origin(annotation) is dict or annotation is dict:
        # A dict of scalars is an Arrow map, which Perspective shows as JSON text. Any other dict is serialized here.
        map_types = _map_types(annotation)
        if map_types is None:
            return pyarrow.string(), _json_builder, {}
        arrow_type = pyarrow.map_(*map(_scalar_arrow_type, map_types))
        return arrow_type, _array_builder(arrow_type), {}
    if not isinstance(annotation, type):
        return None
    if issubclass(annotation, (PyEnum, CspEnum)):
        return pyarrow.string(), _enum_builder(annotation), {}
    arrow_type = _scalar_arrow_type(annotation)
    return None if arrow_type is None else (arrow_type, _array_builder(arrow_type), {})


def _model_builder(cls: type, excluded: ExcludedColumns | None, within: frozenset[type]) -> tuple[pyarrow.DataType, _Builder, dict[str, str]]:
    """`_builder` for a pydantic model, which is read as `PspArrowEncoder` reads it: its serializers and the fields it leaves unset included."""
    spec = _psp._arrow_spec(cls, excluded, None, within)
    arrow_type = pyarrow.struct(spec.fields)
    described = {name: column["description"] for name, column in _psp._column_descriptions(cls, excluded, None, within).items()}
    columns = _psp._attribute_columns(spec)
    if columns is not None:
        return arrow_type, _struct_builder(columns, arrow_type), described
    dump = _DumpedRows(spec, _psp._struct_fixer(spec.fixers) if spec.fixers else None)

    def build(values: list[Any]) -> pyarrow.Array:
        # Through `model_dump`, for a model whose attributes could serialize differently.
        rows = iter(dump([value for value in values if value is not None]))
        return pyarrow.array([None if value is None else next(rows) for value in values], type=arrow_type)

    return arrow_type, build, described


def list_fields(cls: type) -> list[str]:
    """The fields of a record type that are lists of scalars or enums."""
    names = []
    for name, annotation in (row_fields(cls) or {}).items():
        element = _element(_plain(annotation))
        if element is not None:
            inner = _plain(element[0])
            if isinstance(inner, type) and (issubclass(inner, (PyEnum, CspEnum)) or _scalar_arrow_type(inner) is not None):
                names.append(name)
    return names


def _attribute(name: str) -> Callable[[Any], Any]:
    # With a default, as a `csp.Struct` raises for a field it leaves unset, and a nested record can be None.
    return lambda record: getattr(record, name, None)


def _native_spec(name: str, annotation: Any, arrow_type: pyarrow.DataType) -> tuple | None:
    """What `_psp_native.extract` takes for a field it can read, a number, text, boolean, date, time or enum, or None for any other."""
    plain = _plain(annotation)
    if not isinstance(plain, type):
        return None
    if issubclass(plain, (PyEnum, CspEnum)):
        kind = "enum"
    elif _scalar_arrow_type(plain) is not None:
        kind = "scalar"
    else:
        return None
    return _native_column(_Column(name, plain, False, kind, None), arrow_type, False)


class _RowColumns:
    """Builds the Arrow columns of a record type from its instances' attributes and what its declared columns read.

    The plain columns are read natively where `_psp_native` is built, in one pass over the records, each
    as the attribute of its name.
    """

    def __init__(
        self, cls: type, excluded_columns: ExcludedColumns | None, declared: dict[str, Column] | None, within: frozenset[type] = frozenset()
    ):
        declared = declared or {}
        self.fields: list[pyarrow.Field] = []
        self._columns: list[tuple[str, Callable[[Any], Any], _Builder]] = []
        #: The columns read from a field.
        self.from_fields: list[str] = []
        #: The description of each column that has one, by the name Perspective gives the column.
        self.described: dict[str, str] = {}
        #: The columns that are a field, read as it is or as a declared column reads it, which a `csp.Struct` record can leave unset.
        self.of_fields: list[str] = []
        #: The columns `_psp_native` reads, as it takes them, and the Arrow type of each by name.
        self._native: tuple = ()
        self._native_types: dict[str, pyarrow.DataType] = {}
        #: `_psp_native.extract`, bound here so that an encoder keeps the reader it was made with.
        self._extract = getattr(_psp._psp_native, "extract", None)
        fields = {name: annotation for name, annotation in (row_fields(cls) or {}).items() if not name.startswith("_")}
        descriptions = _field_descriptions(cls) if fields else {}
        for name in [*fields, *(name for name in declared if name not in fields)]:
            excluded = _is_excluded(name, excluded_columns) if excluded_columns else False
            if excluded is True:
                continue
            if name in fields and (name not in declared or _reads_its_field(declared[name])):
                self.of_fields.append(name)
            if name in declared:
                column = declared[name]
                read = _column_reader(name, column)
                self._add(name, column.type, lambda record, read=read: None if record is None else read(record), _array_builder(column.type))
                # One that reads the attribute of its name is read as a field is. A dict among the records is left to pyarrow.
                if column.value is None and column.type in _psp._NATIVE_KINDS and self._extract is not None:
                    self._native += ((name, _psp._NATIVE_KINDS[column.type], False, (), ()),)
                    self._native_types[name] = column.type
                description = column.description or descriptions.get(name)
                if description and not _is_flattened(column.type):
                    self.described[name] = description
                continue
            built = _builder(fields[name], excluded or None, within | {cls})
            if built is None:
                self.of_fields.remove(name)
                log.warning(f"Field has no perspective conversion, ignoring in perspective tables: {cls.__name__}.{name}")
                continue
            self._add(name, built[0], _attribute(name), built[1])
            self.from_fields.append(name)
            native = _native_spec(name, fields[name], built[0])
            if native is not None:
                self._native += (native,)
                self._native_types[name] = built[0]
            self.described.update({f"{name}.{inner}": description for inner, description in built[2].items()})
            if name in descriptions and not _is_flattened(built[0]):
                self.described[name] = descriptions[name]
        self._cls = cls

    def _add(self, name: str, arrow_type: pyarrow.DataType, read: Callable[[Any], Any], build: _Builder) -> None:
        self.fields.append(pyarrow.field(name, arrow_type))
        self._columns.append((name, read, build))

    def arrays(self, records: list[Any], without: Container[str] = ()) -> list[pyarrow.Array]:
        """One array per column, less those named in `without`; a `None` record is a null row of every column."""
        native = self._native_arrays(records, without)
        out = []
        for name, read, build in self._columns:
            if name in without:
                continue
            if name in native:
                out.append(native[name])
                continue
            try:
                out.append(build(list(map(read, records))))
            except (pyarrow.ArrowException, AttributeError) as error:
                # An AttributeError is a value that is no record at all where a field holds a pydantic model.
                raise TypeError(f"Column {name!r} of {self._cls.__name__} does not hold its declared type: {error}") from error
        return out

    def _native_arrays(self, records: list[Any], without: Container[str]) -> dict[str, pyarrow.Array]:
        """The columns `_psp_native` reads, by name; none where a value is not of its column's type, or a record is a dict."""
        columns = tuple(column for column in self._native if column[0] not in without) if without else self._native
        if not columns:
            return {}
        buffers = self._extract(records, columns, True)
        if buffers is None:
            return {}
        rows = len(records)
        return {column[0]: _native_array(self._native_types[column[0]], rows, *buffer) for column, buffer in zip(columns, buffers)}

    def describe(self) -> str:
        """How the columns are read, for a log."""
        return f"{len(self._native)} of {len(self._columns)} native"


class PspRowsEncoder(PspEncoder):
    """Turns records that are not pydantic models into an Arrow table that Perspective flattens itself.

    The columns are the fields `row_fields` reads off the record type, as `PspArrowEncoder` gives them for
    a pydantic model, with `columns` in place of the fields of their names and after the rest. A type
    with no fields to read has only `columns`. Columns are built from the records' attributes, the plain
    ones natively where `_psp_native` is built.

    A `csp.Struct` can leave fields unset, which are null. With `partial`, `encode` leaves out the
    columns of the fields its first item leaves unset instead, as `PspArrowEncoder` does, a column
    declared in place of such a field included.
    """

    def __init__(self, cls: type, excluded_columns: ExcludedColumns | None = None, columns: dict[str, Column] | None = None):
        self.cls = cls
        self._rows = _RowColumns(cls, excluded_columns, columns)
        self._declared = {name: column for name, column in (columns or {}).items() if name in {field.name for field in self._rows.fields}}
        self.schema = pyarrow.schema(self._rows.fields)
        self._can_unset = isinstance(cls, type) and issubclass(cls, CspStruct)

    def describe(self) -> str:
        return f"attribute reader ({self._rows.describe()}; {len(self._declared)} declared columns)"

    def metadata(self) -> dict[str, Any]:
        """The class docstring as the table's description, and the description of each column that has one.

        A column's is its `Column`'s, or its field's: see `_field_descriptions`. Those of a nested record's
        fields are under their dotted column names.
        """
        metadata = _class_description(self.cls)
        if self._rows.described:
            metadata["columns"] = {name: {"description": description} for name, description in self._rows.described.items()}
        return metadata

    def encode(self, items: Iterable[Any], partial: bool = False) -> pyarrow.Table:
        items = list(items)
        unset = ()
        # Of the first record there is: a None among them is a row of nulls, and sets no field.
        first = next((item for item in items if item is not None), None) if partial and self._can_unset else None
        if first is not None:
            unset = {name for name in self._rows.of_fields if not hasattr(first, name)}
        schema = pyarrow.schema([field for field in self.schema if field.name not in unset]) if unset else self.schema
        # In chunks, as `PspArrowEncoder` encodes: `_psp_native` holds the GIL for a whole call.
        size = _psp._ENCODE_CHUNK
        if len(items) <= size:
            return pyarrow.Table.from_arrays(self._rows.arrays(items, unset), schema=schema)
        chunks = [self._rows.arrays(items[start : start + size], unset) for start in range(0, len(items), size)]
        return pyarrow.Table.from_arrays([pyarrow.chunked_array(column) for column in zip(*chunks)], schema=schema)
