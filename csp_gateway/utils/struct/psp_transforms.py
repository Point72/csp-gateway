"""Markers that say how a channel's ticks become the rows of its Perspective tables.

One goes in the channel's ``Annotated`` metadata, beside any ``State`` or ``Stage``::

    orders: Annotated[ts[Order], PerspectiveTransforms.columns(legs=Column(str, summarize_legs))] = None
"""

from collections.abc import Callable, Mapping
from typing import Any

import pyarrow
from pydantic import BaseModel

from .psp import Column, ExcludedColumns, PspArrowEncoder, PspEncoder, _columns, _is_excluded, _text, psp_arrow_type
from .psp_rows import PspRowsEncoder, list_fields, row_fields

__all__ = (
    "PerspectiveTransform",
    "PerspectiveTransforms",
)


class PerspectiveTransform:
    """How a channel's records become the rows of its Perspective tables, declared in the channel's ``Annotated`` metadata."""

    def encoder(self, row_type: type, excluded_columns: ExcludedColumns | None = None) -> PspEncoder:
        """The encoder for a table of the channel, whose records are of `row_type`."""
        raise NotImplementedError


def _declared(columns: Mapping[str, Any]) -> dict[str, Column]:
    """`columns` as `Column`s whose types are Arrow types."""
    out = {}
    for name, column in columns.items():
        if not isinstance(column, Column):
            column = Column(column)
        arrow_type = column.type if isinstance(column.type, pyarrow.DataType) else psp_arrow_type(column.type)
        if arrow_type is None:
            raise TypeError(f"Column {name!r} is declared as {column.type!r}, which has no Perspective type: declare it as a pyarrow.DataType")
        out[name] = column._replace(type=arrow_type)
    return out


def _is_model(row_type: Any) -> bool:
    return isinstance(row_type, type) and issubclass(row_type, BaseModel)


class _Columns(PerspectiveTransform):
    def __init__(self, columns: dict[str, Column]):
        self._columns = columns

    def encoder(self, row_type: type, excluded_columns: ExcludedColumns | None = None) -> PspEncoder:
        encoder = PspArrowEncoder if _is_model(row_type) else PspRowsEncoder
        return encoder(row_type, excluded_columns, self._columns)


class _BatchEncoder(PspEncoder):
    """Gets a batch's table from a function of its records."""

    def __init__(self, cls: type, schema: pyarrow.Schema, build: Callable[[list], pyarrow.Table], dropped: list[str]):
        self.cls = cls
        self.schema = schema
        self._build = build
        self._dropped = dropped

    def describe(self) -> str:
        return f"batch function {getattr(self._build, '__name__', self._build)!r}"

    def encode(self, items, partial: bool = False) -> pyarrow.Table:
        table = self._build(list(items))
        if not isinstance(table, pyarrow.Table):
            raise TypeError(f"Batch of {self.cls.__name__} was built as {type(table).__name__}, and has to be a pyarrow.Table")
        dropped = [name for name in self._dropped if name in table.schema.names]
        if dropped:
            table = table.drop_columns(dropped)
        if not table.schema.equals(self.schema):
            raise TypeError(f"Batch of {self.cls.__name__} was built with the schema\n{table.schema}\nand is declared with\n{self.schema}")
        return table


class _Batch(PerspectiveTransform):
    def __init__(self, schema: pyarrow.Schema, build: Callable[[list], pyarrow.Table]):
        self._schema = schema
        self._build = build

    def encoder(self, row_type: type, excluded_columns: ExcludedColumns | None = None) -> PspEncoder:
        dropped = [name for name in self._schema.names if excluded_columns and _is_excluded(name, excluded_columns) is True]
        schema = pyarrow.schema([field for field in self._schema if field.name not in dropped])
        return _BatchEncoder(row_type, schema, self._build, dropped)


def _joined(name: str, separator: str, front: str, end: str) -> Callable[[Any], str | None]:
    def value(record: Any) -> str | None:
        items = getattr(record, name, None)
        return None if items is None else f"{front}{separator.join('null' if item is None else _text(item) for item in items)}{end}"

    # The field of this name as text, so unset where the field is: see `Column`.
    value.reads_its_field = True
    return value


class _StringifyLists(PerspectiveTransform):
    def __init__(self, separator: str, front: str, end: str):
        self._affixes = (separator, front, end)

    def encoder(self, row_type: type, excluded_columns: ExcludedColumns | None = None) -> PspEncoder:
        if _is_model(row_type):
            names = [column.name for column in _columns(row_type, None) if column.is_list and column.kind in ("scalar", "enum", "text")]
        elif row_fields(row_type) is not None:
            names = list_fields(row_type)
        else:
            raise TypeError(
                f"stringify_lists reads the list fields of a record type, and {row_type!r} has none to read: declare its columns with columns"
            )
        columns = {name: Column(pyarrow.string(), _joined(name, *self._affixes)) for name in names}
        encoder = PspArrowEncoder if _is_model(row_type) else PspRowsEncoder
        return encoder(row_type, excluded_columns, columns)


class PerspectiveTransforms:
    """The transforms a channel can declare for its Perspective tables. One per channel."""

    @staticmethod
    def columns(columns: Mapping[str, Any] | None = None, /, **named: Any) -> PerspectiveTransform:
        """Columns by name, each a type or a `Column`. A type reads the attribute of that name.

        For a record type whose fields can be read (a pydantic model, dataclass, `csp.Struct` or
        `msgspec.Struct`) these take the place of the fields of their names and add to the rest, which
        stay as they are. For any other type they are all of the table's columns.
        """
        return _Columns(_declared({**(columns or {}), **named}))

    @staticmethod
    def batch(schema: pyarrow.Schema, build: Callable[[list], pyarrow.Table]) -> PerspectiveTransform:
        """A function that gives each batch of records as a table of `schema`, for a type that builds Arrow itself."""
        return _Batch(schema, build)

    @staticmethod
    def stringify_lists(separator: str = ",", front: str = "[", end: str = "]") -> PerspectiveTransform:
        """Each field that is a list of scalars or enums as one text column: its elements as text, enums by name, joined.

        A list of structs is left as it is: summarize one with `columns`.
        """
        return _StringifyLists(separator, front, end)
