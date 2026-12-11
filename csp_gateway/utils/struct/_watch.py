"""Changes made in place to structs that a state keeps encoded rows for.

A consumer registers once (``register``), then watches records with an int token each. When a watched record, or a
pydantic model reached from its fields (directly, or in lists, tuples, sets and dict values), has a field assigned (or,
on a ``GatewayStruct``, deleted), ``consumer._struct_changed(token)`` is called on the changing thread, after the change.

Only attribute assignment is seen, on a ``GatewayStruct`` and on plain pydantic model classes whose hierarchy does not
define ``__setattr__`` (hooked when an instance is first reached; nothing is installed before the first ``register``).
Not seen: changes inside containers, ``object.__setattr__``, ``__dict__`` writes, models whose classes define
``__setattr__`` (other than ``GatewayStruct`` subclasses calling ``super()``), and JSON depending on anything else.

Watches are ints keyed by ``id(struct)``, so watching a million records allocates nothing the garbage collector tracks.
A struct that dies while watched (taken out of a watched record in place) leaves its watch behind, and a struct that
later gets its id notifies for it, which only costs the consumer some work.
"""

import itertools
import threading
import typing
import weakref
from functools import cache
from typing import Any

from pydantic import BaseModel

from .base import GatewayStruct

__all__ = ("register", "unregister", "unwatch", "watch")

# A watch is ``token << _OWNER_BITS | consumer number``
_OWNER_BITS = 32
_OWNER_MASK = (1 << _OWNER_BITS) - 1
# The watch of each watched struct, by id of the struct, or the set of them for a struct watched more than once (a
# record in two states, a struct in two records). Sets are replaced, never changed, so _notify reads them lock-free.
_watches: dict[int, int | frozenset[int]] = {}
# Serializes changes to a struct's watches other than adding its first one
_lock = threading.Lock()
# Weak references to the consumers, by number
_consumers: dict[int, weakref.ref] = {}
_numbers = itertools.count(1)
# Numbers of consumers gone whose watches are still to remove
_gone: list[int] = []
_installed = False
# Unparameterized containers, which can hold anything
_CONTAINERS = (list, tuple, set, frozenset, dict)


def _notify(key: int) -> None:
    watches = _watches.get(key)
    for watch in (watches,) if type(watches) is int else watches or ():
        consumer = _consumers.get(watch & _OWNER_MASK)
        consumer = consumer() if consumer is not None else None
        if consumer is not None:
            consumer._struct_changed(watch >> _OWNER_BITS)


# The __setattr__ after the class _setattr is installed on in each class's MRO (pydantic's, unless a mixin has one),
# by class: a lookup here costs a third of super()
_next_setattr: dict[type, Any] = {}


def _resolve_setattr(cls: type) -> Any:
    mro = cls.__mro__
    hooked = next(index for index, base in enumerate(mro) if base.__dict__.get("__setattr__") is _setattr)
    for base in mro[hooked + 1 :]:
        # A base hooked too (a plain model class reached after its subclass) is skipped
        setattr_ = base.__dict__.get("__setattr__")
        if setattr_ is not None and setattr_ is not _setattr:
            _next_setattr[cls] = setattr_
            return setattr_


def _setattr(self, name: str, value: Any) -> None:
    cls = type(self)
    (_next_setattr.get(cls) or _resolve_setattr(cls))(self, name, value)
    if id(self) in _watches:
        _notify(id(self))


def _delattr(self, name: str) -> None:
    super(GatewayStruct, self).__delattr__(name)
    if id(self) in _watches:
        _notify(id(self))


def unregister(number: int) -> None:
    """Stop notifying consumer ``number``; its watches go at the next watch(). Takes no lock: the garbage collector
    calls it, maybe within _lock."""
    _consumers.pop(number, None)
    _gone.append(number)


def _sweep() -> None:
    gone = set()
    while _gone:
        gone.add(_gone.pop())
    found = [
        (key, watch)
        for key, watches in list(_watches.items())
        for watch in ((watches,) if type(watches) is int else watches)
        if watch & _OWNER_MASK in gone
    ]
    # One at a time, so as not to hold up a state unwatching the records it replaces
    for key, watch in found:
        with _lock:
            _remove(key, watch)


def register(consumer: Any) -> int:
    """A number for ``consumer`` to watch structs with; its watches go when it does."""
    global _installed
    if not _installed:
        GatewayStruct.__setattr__ = _setattr
        GatewayStruct.__delattr__ = _delattr
        _installed = True
    number = next(_numbers)
    _consumers[number] = weakref.ref(consumer)
    weakref.finalize(consumer, unregister, number).atexit = False
    return number


def _may_hold_model(annotation: Any) -> bool:
    """Whether a field of this annotation can hold a pydantic model, directly or in a container."""
    if annotation is Any or annotation is object or isinstance(annotation, (str, typing.ForwardRef, typing.TypeVar)):
        return True
    origin = typing.get_origin(annotation)
    if origin is typing.Literal:
        return False
    args = typing.get_args(annotation)
    if origin is typing.Annotated:
        return _may_hold_model(args[0])
    if args:
        return any(_may_hold_model(arg) for arg in args)
    # A bare container (``list``, ``typing.List``) can hold anything
    return annotation in _CONTAINERS or origin in _CONTAINERS or (isinstance(annotation, type) and issubclass(annotation, BaseModel))


@cache
def _nested_fields(cls: type) -> tuple[str, ...]:
    """The fields of ``cls`` that can hold a pydantic model."""
    return tuple(name for name, field in cls.model_fields.items() if _may_hold_model(field.annotation))


# What _reached does with a value, by type (isinstance on a pydantic model class runs Python code): its fields'
# names for a pydantic model, _ITEMS for a container to look into, or None
_ITEMS = object()
_UNKNOWN = object()
_kinds: dict[type, Any] = {}


def _kind(cls: type) -> Any:
    if issubclass(cls, BaseModel):
        if cls is not BaseModel and cls.__setattr__ is BaseModel.__setattr__:
            # A plain model class nothing in whose hierarchy changes assignment: watched as GatewayStruct is
            cls.__setattr__ = _setattr
        kind = _nested_fields(cls)
    elif issubclass(cls, _CONTAINERS):
        kind = _ITEMS
    else:
        kind = None
    _kinds[cls] = kind
    return kind


def _reached(struct: Any, names: tuple[str, ...]) -> list:
    """The pydantic models reached from the fields ``names`` of ``struct`` (some maybe more than once)."""
    found = []
    # Structs with fields that can hold structs, already looked into: only they can make a cycle
    seen = None
    fields = struct.__dict__
    pending = [fields.get(name) for name in names]
    while pending:
        value = pending.pop()
        kind = _kinds.get(type(value), _UNKNOWN)
        if kind is _UNKNOWN:
            kind = _kind(type(value))
        if kind is None:
            continue
        if kind is _ITEMS:
            pending.extend(value.values() if isinstance(value, dict) else value)
            continue
        if kind:
            if seen is None:
                seen = {id(struct)}
            if id(value) in seen:
                continue
            seen.add(id(value))
            fields = value.__dict__
            pending.extend([fields.get(name) for name in kind])
        found.append(value)
    return found


def _add(key: int, watch: int) -> None:
    with _lock:
        watches = _watches.setdefault(key, watch)
        if type(watches) is int:
            if watches != watch:
                _watches[key] = frozenset((watches, watch))
        elif watch not in watches:
            _watches[key] = watches | {watch}


def _remove(key: int, watch: int) -> None:
    # Under _lock
    watches = _watches.get(key)
    if watches == watch:
        del _watches[key]
    elif type(watches) is frozenset and watch in watches:
        rest = watches - {watch}
        _watches[key] = next(iter(rest)) if len(rest) == 1 else rest


def watch(records: list, number: int, tokens: list[int]) -> None:
    """Watch each of ``records``, and the models reached from its fields, for consumer ``number`` with its token."""
    if _gone:
        _sweep()
    if number not in _consumers:
        return
    add = _watches.setdefault
    for record, token in zip(records, tokens):
        cls = type(record)
        names = _kinds.get(cls, _UNKNOWN)
        if names is _UNKNOWN:
            names = _kind(cls)
        if names is None or names is _ITEMS:
            continue
        entry = token << _OWNER_BITS | number
        if add(id(record), entry) != entry:
            _add(id(record), entry)
        if names:
            for struct in _reached(record, names):
                if add(id(struct), entry) != entry:
                    _add(id(struct), entry)


def unwatch(record: Any, number: int, token: int) -> None:
    """Stop watching ``record``, and the models reached from its fields, for consumer ``number`` with ``token``."""
    key = id(record)
    if key not in _watches or not issubclass(type(record), BaseModel):
        return
    entry = token << _OWNER_BITS | number
    names = _nested_fields(type(record))
    with _lock:
        for struct in [record, *_reached(record, names)] if names else [record]:
            _remove(id(struct), entry)
