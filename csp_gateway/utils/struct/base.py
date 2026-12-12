import inspect
import math
import operator
import threading
import weakref
from _weakref import _remove_dead_weakref
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import UTC, date, datetime, time, timedelta, timezone
from functools import cache
from typing import Annotated, Any, ClassVar, Literal, Optional, Self, TypeVar

from csp import Enum as CspEnum
from pydantic import BaseModel, ConfigDict, TypeAdapter, ValidationInfo, WrapValidator, field_serializer, model_serializer, model_validator
from pydantic_core import SchemaSerializer, core_schema

from ..exceptions import LookupConflict
from ..id_generator import get_counter
from .enum_serialization import enum_names_annotation
from .psp import PerspectiveUtilityMixin, model_metadata

try:
    from ...csp_gateway import encode as _encode_native
except ImportError:  # pydantic-core serializes the records where the Rust extension is not built, as in the client wheel.
    _encode_native = None

IdType = str

#: A validator receives a value and returns the (possibly transformed) value, or raises to reject it.
ValidatorFn = Callable[[Any], Any]

#: Accepted ``mode`` arguments; "pre"/"post" are aliases for "before"/"after".
ValidatorMode = Literal["before", "pre", "after", "post"]

_TYPE_ADAPTERS: dict = {}

__all__ = (
    "GatewayLookupMixin",
    "GatewayPydanticMixin",
    "GatewayStruct",
    "GatewayStructMixins",
    "IdType",
    "ValidatorFn",
    "ValidatorMode",
    "claim_lookup",
    "disable_weak_lookup",
    "enable_weak_lookup",
    "global_lookup",
    "incoming",
    "is_gateway_struct_like",
    "type_adapter_for",
    "validate_incoming",
)

T = TypeVar("T")

# Global registry: maps ID -> instance for all GatewayLookupMixin instances
_global_registry: dict[str, Any] = {}

# Class-specific registry: maps (class, ID) -> instance
_class_registry: dict[tuple, Any] = {}

# Whether the registries hold each instance through one _WeakEntry, so it resolves only while something else holds it.
_WEAK_LOOKUP = False

# Bumped on every validator registration/clear so per-class resolved caches invalidate without having
# to know which classes in which MRO were affected.
_validator_registry_version = 0

_CONSTRUCTION = "csp_gateway_construction"
_FIELD_VALUES = "csp_gateway_field_values"
# Validation context for records arriving from a client, which are registered for lookup only once accepted
_INCOMING = "csp_gateway_incoming"

# Held while a client's records are checked against the registry and registered
_CLAIM_LOCK = threading.Lock()

# Core-schema metadata key marking a schema this class has already wrapped.
_WRAPPED_MARKER = "csp_gateway_validated"

# Serialization-context key asking the timestamp serializer to keep the stored offset.
_PRESERVE_TZ = "csp_gateway_preserve_tz"


def _records(value: Any) -> Iterator["GatewayLookupMixin"]:
    """The structs in `value` (a struct, or a list or dict of them), with the structs nested in each."""
    if isinstance(value, (list, tuple)):
        for item in value:
            yield from _records(item)
    elif isinstance(value, dict):
        for item in value.values():
            yield from _records(item)
    elif isinstance(value, GatewayLookupMixin):
        yield value
        for name in type(value).model_fields:
            yield from _records(getattr(value, name, None))


@contextmanager
def claim_lookup(value: Any) -> Iterator[None]:
    """Register a client's records for lookup while the caller accepts them.

    For records validated with `incoming`. Raises `LookupConflict`, registering none of them, if any id is
    already registered to another record or is used twice. If the `with` body raises, the records are
    unregistered again, so a rejected request leaves lookup as it was.
    """
    records = [record for record in _records(value) if getattr(type(record), "_include_in_lookup", True) and getattr(record, "id", None) is not None]
    with _CLAIM_LOCK:
        claimed: dict[Any, Any] = {}
        for record in records:
            other = claimed.get(record.id, global_lookup(record.id))
            if other is not None and other is not record:
                raise LookupConflict(f"id already in use: {record.id}")
            claimed[record.id] = record
        for record in records:
            record._register()
    try:
        yield
    except BaseException:
        with _CLAIM_LOCK:
            for record in records:
                record._unregister()
        raise


_INCOMING_ADAPTERS: dict = {}


def validate_incoming(typ: Any, value: Any) -> Any:
    """Validate a client's `value` as `typ`, as `incoming` does."""
    adapter = _INCOMING_ADAPTERS.get(typ)
    if adapter is None:
        adapter = _INCOMING_ADAPTERS[typ] = TypeAdapter(typ)
    return adapter.validate_python(value, context={_INCOMING: True})


def incoming(typ: Any) -> Any:
    """`typ` annotated to validate a client's request body without registering it for lookup.

    The client's ids are kept. Wrap accepting new records in `claim_lookup`; a body that only names an
    existing record (one to remove) is never registered. The JSON schema is that of `typ`.
    """

    def validate(value: Any, handler: Any) -> Any:
        return validate_incoming(typ, value)

    return Annotated[typ, WrapValidator(validate)]


def global_lookup(id: IdType, cls: type[T] | None = None) -> T | None:
    """Look up a GatewayStruct instance by ID.

    Args:
        id: The unique ID of the instance to look up.
        cls: Optional class to filter by. If provided, only returns
             instances of that specific class.

    Returns:
        The instance if found, None otherwise.
    """
    entry = _global_registry.get(id) if cls is None else _class_registry.get((cls, id))
    return entry() if type(entry) is _WeakEntry else entry


class _WeakEntry(weakref.ref):
    """A weak registry entry that drops itself from both registries once its instance is gone."""

    __slots__ = ("cls", "id")

    def __new__(cls, instance: Any, id: IdType) -> Self:
        self = super().__new__(cls, instance, _evict)
        self.cls, self.id = type(instance), id
        return self


def _evict(entry: _WeakEntry) -> None:
    # Runs on whichever thread drops the last reference. Each removal is atomic and only of a dead entry, so
    # an instance registered under the same ID since stays.
    _remove_dead_weakref(_global_registry, entry.id)
    _remove_dead_weakref(_class_registry, (entry.cls, entry.id))


def enable_weak_lookup() -> None:
    """Hold registered instances weakly: ``lookup`` and ``global_lookup`` resolve an ID only while
    something else, such as a state or a csp edge, still references its instance, so replaced records are released.

    Instances registered before the call move over; switch before records are created by other threads.
    """
    global _WEAK_LOOKUP
    _WEAK_LOOKUP = True
    # Copies, not views: a collection while walking can evict entries.
    for registry in (_global_registry, _class_registry):
        for key, instance in registry.copy().items():
            if type(instance) is not _WeakEntry:
                registry[key] = _WeakEntry(instance, key if registry is _global_registry else key[1])


def disable_weak_lookup() -> None:
    """Hold every registered instance for the life of the process (the default); instances still alive move back."""
    global _WEAK_LOOKUP
    _WEAK_LOOKUP = False
    for registry in (_global_registry, _class_registry):
        for key, entry in registry.copy().items():
            if type(entry) is _WeakEntry and (instance := entry()) is not None:
                registry[key] = instance


class GatewayLookupMixin:
    # Shared global ID generator
    id_generator = None

    def __init_subclass__(cls, **kwargs):
        super().__init_subclass__(**kwargs)
        # Use the single global generator for all classes
        if GatewayLookupMixin.id_generator is None:
            GatewayLookupMixin.id_generator = get_counter()
        cls.id_generator = GatewayLookupMixin.id_generator
        cls._include_in_lookup = True

    def __init__(self, **kwargs: Any) -> None:
        self.__pydantic_validator__.validate_python(kwargs, self_instance=self, context={_CONSTRUCTION: True})

    @model_validator(mode="before")
    @classmethod
    def _mint_identity(cls, data: Any, info: ValidationInfo) -> Any:
        """Fill in a fresh id/timestamp for any the caller left out."""
        if not isinstance(data, dict) or (isinstance(info.context, dict) and info.context.get(_FIELD_VALUES, False)):
            return data
        fields = cls.model_fields
        missing = {}
        # Absent, not falsy: an explicit ``None`` is the caller saying "no value", and overwriting it
        # with a freshly minted one would lose that.
        if "id" in fields and "id" not in data:
            missing["id"] = str(cls.id_generator.next())
        if "timestamp" in fields and "timestamp" not in data:
            # Naive UTC, the only shape a csp timestamp ever had; mixing aware and naive values
            # in one field makes ordinary comparisons raise.
            missing["timestamp"] = datetime.now(UTC).replace(tzinfo=None)
        # Copy rather than mutate: the caller owns the dict handed to model_validate.
        return {**data, **missing} if missing else data

    def model_post_init(self, context: Any, /) -> None:
        super().model_post_init(context)
        if not (isinstance(context, dict) and (context.get(_FIELD_VALUES, False) or context.get(_INCOMING))):
            self._register()

    def _register(self) -> None:
        if getattr(type(self), "_include_in_lookup", True):
            id = getattr(self, "id", None)
            if id is not None:
                entry = _WeakEntry(self, id) if _WEAK_LOOKUP else self
                _global_registry[id] = entry
                _class_registry[(type(self), id)] = entry

    def _unregister(self) -> None:
        id = getattr(self, "id", None)
        if global_lookup(id) is self:
            del _global_registry[id]
        if global_lookup(id, type(self)) is self:
            del _class_registry[(type(self), id)]

    @classmethod
    def omit_from_lookup(cls, omit=True):
        cls._include_in_lookup = not omit

    @classmethod
    def included_in_lookup(cls):
        return cls._include_in_lookup

    @classmethod
    def generate_id(cls) -> str:
        return str(cls.id_generator.next())

    @classmethod
    def lookup(cls, id: IdType) -> Any | None:
        """Look up an instance by ID, scoped to this class.

        Args:
            id: The unique ID of the instance to look up.

        Returns:
            The instance if found in this class's registry, None otherwise.
        """
        return global_lookup(id, cls)


class GatewayPydanticMixin:
    # Validators registered through add_validator, invoked by the _validate_gateway_struct wrap
    # validator. Deliberately unannotated so csp does not treat them as Struct fields.
    _pre_validators = []
    _post_validators = []

    # Accepted ``mode`` values -> internal registry attribute (both "before"/"pre" and "after"/"post").
    _VALIDATOR_MODE_ATTRS = {
        "before": "_pre_validators",
        "pre": "_pre_validators",
        "after": "_post_validators",
        "post": "_post_validators",
    }

    # Registry attribute -> attribute holding this class's MRO-resolved (version, validators) cache.
    _VALIDATOR_CACHE_ATTRS = {
        "_pre_validators": "_pre_validators_resolved",
        "_post_validators": "_post_validators_resolved",
    }

    @classmethod
    def _validator_mode_attr(cls, mode: ValidatorMode) -> str:
        """Resolve a public ``mode`` ("before"/"pre"/"after"/"post") to its registry attribute name."""
        try:
            return cls._VALIDATOR_MODE_ATTRS[mode]
        except (KeyError, TypeError):
            raise ValueError(f"mode must be 'before'/'pre' or 'after'/'post'; got {mode!r}") from None

    @classmethod
    def add_validator(cls, fn: ValidatorFn | None = None, *, mode: ValidatorMode = "after") -> ValidatorFn | Callable[[ValidatorFn], ValidatorFn]:
        """Register a validator invoked during pydantic validation.

        A validator ``fn(value) -> value`` receives the value and returns the (possibly transformed)
        value; it rejects the input by raising ``ValueError`` (or ``AssertionError``), which pydantic
        converts into a ``ValidationError`` and the REST API reports as a 422. Any OTHER exception type
        propagates uncaught and reaches the client as a 500, so a validator that rejects untrusted input
        must raise ``ValueError`` -- guard lookups rather than letting a ``KeyError`` escape.

        An "after" validator must return an instance of the class being validated; returning another type
        raises ``TypeError``. Returning ``None`` is likewise an error unless the incoming value was itself
        ``None``.

        ``mode="before"`` (alias ``"pre"``) runs on the raw input (usually a dict) before construction --
        useful for accepting legacy/aliased input shapes. It is skipped when the input is already a
        constructed struct, so a "before" validator only ever sees unconstructed input. It must not set
        ``id`` or ``timestamp`` when the caller asked for fresh ones; those are re-scrubbed afterwards.
        ``mode="after"`` (alias ``"post"``, the default) runs on the constructed struct, dispatched on
        that struct's concrete type. ``fn`` may be any callable -- a lambda, or a bound method of some
        other object (e.g. an adapter holding a secmaster). Validators registered on base classes also
        run (aggregated across the MRO); registering on ``GatewayStruct`` or ``GatewayPydanticMixin``
        therefore instruments every struct in the process. Usable directly, as a bare decorator
        (``@Struct.add_validator``), or as a decorator factory (``@Struct.add_validator(mode="before")``).
        Returns ``fn``.
        """
        attr = cls._validator_mode_attr(mode)

        def _register(func: ValidatorFn) -> ValidatorFn:
            if not callable(func):
                raise TypeError(f"validator must be callable; got {func!r}")
            # Give this class its own list rather than mutating an inherited one.
            if attr not in cls.__dict__:
                setattr(cls, attr, [])
            getattr(cls, attr).append(func)
            global _validator_registry_version
            _validator_registry_version += 1
            return func

        if fn is None:
            return _register
        return _register(fn)

    @classmethod
    def _collect_validators(cls, attr: str) -> tuple[ValidatorFn, ...]:
        """Aggregate validators of one kind (``_pre_validators``/``_post_validators``) across the MRO.

        The result is cached on the class, keyed by the global registry version, so any registration or
        clear anywhere invalidates it. The version is sampled BEFORE the walk: a registration racing the
        walk then leaves the cache stamped older than the global and the next read recomputes.
        """
        cache_attr = cls._VALIDATOR_CACHE_ATTRS[attr]
        version = _validator_registry_version
        cached = cls.__dict__.get(cache_attr)
        if cached is not None and cached[0] == version:
            return cached[1]
        collected = []
        for klass in reversed(cls.__mro__):
            collected.extend(klass.__dict__.get(attr, ()))
        resolved = tuple(collected)
        setattr(cls, cache_attr, (version, resolved))
        return resolved

    @classmethod
    def run_validators(cls, val: Any, *, mode: ValidatorMode = "after") -> Any:
        """Run the registered validators of one kind on ``val``; return the (possibly transformed) value.

        Each validator must return the value, raising ``ValueError`` to reject it. Returning ``None`` is
        rejected as a forgotten ``return`` -- unless the incoming value was itself ``None``, in which case
        the value passes through and the type error surfaces normally. An "after" validator must return an
        instance of ``cls``. Useful for manually validating a natively/CSP-constructed struct, which does
        not auto-run validators.
        """
        attr = cls._validator_mode_attr(mode)
        enforce_type = attr == "_post_validators"
        label = "after" if enforce_type else "before"
        for fn in cls._collect_validators(attr):
            result = fn(val)
            name = getattr(fn, "__name__", fn)
            if result is None and val is not None:
                raise ValueError(
                    f"{cls.__name__}: {label!r} validator {name!r} returned None; validators must return the (possibly transformed) value"
                )
            if enforce_type and not isinstance(result, cls):
                raise TypeError(f"{cls.__name__}: 'after' validator {name!r} returned {type(result).__name__}; it must return a {cls.__name__}")
            val = result
        return val

    @classmethod
    def clear_validators(cls, *, mode: ValidatorMode | None = None) -> None:
        """Remove validators registered directly on this class, leaving inherited ones in place.

        ``mode=None`` clears both "before" and "after"; ``"before"``/``"pre"`` or ``"after"``/``"post"``
        clears just that kind. Useful for teardown/idempotency when validators are attached dynamically at
        gateway-build time.
        """
        if mode is None:
            cls._pre_validators = []
            cls._post_validators = []
        else:
            setattr(cls, cls._validator_mode_attr(mode), [])
        global _validator_registry_version
        _validator_registry_version += 1

    @classmethod
    def _validate_gateway_struct_after(cls, val):
        """Validate GatewayStruct after pydantic type validation.
        A validator attached to every GatewayStruct to allow for defining custom
        model-level after validators that run after pydantic type validation.
        If not defined on a child class, the parent's validator will be used.  If defined on a child class, the parent's validator will be ignored. Please call the parent's validator directly if you want to run both.

        Args:
            cls: The class this validator is attached to
            val: The value to validate
        Returns:
            The validated value, possibly modified
        """
        return val

    @classmethod
    def type_adapter(cls):
        # NOTE: Only needed until csp>0.9 is released with this fix
        # We mangle ourselves, explicitly, to make sure that child Structs
        # will get their own type adapters.
        attr_name = f"_{cls.__name__}__pydantic_type_adapter"
        internal_type_adapter = getattr(cls, attr_name, None)
        if internal_type_adapter:
            return internal_type_adapter

        # Late import to avoid autogen issues
        from pydantic import TypeAdapter

        type_adapter = TypeAdapter(cls)
        setattr(cls, attr_name, type_adapter)
        return type_adapter

    @classmethod
    def _scrub_identity(cls, val, info: ValidationInfo):
        """Drop a caller-supplied id/timestamp when the validation context asks for fresh ones."""
        if not isinstance(info.context, dict):
            return val
        new_id = bool(info.context.get("force_new_id", False))
        new_timestamp = bool(info.context.get("force_new_timestamp", False))
        if not (new_id or new_timestamp):
            return val
        if isinstance(val, dict):
            val = val.copy()
            if new_id:
                val.pop("id", None)
            if new_timestamp:
                val.pop("timestamp", None)
        elif isinstance(val, BaseModel):
            # Scrubbing in place would mutate the caller's object and strand it in the lookup registry
            # under its old id, so rebuild instead and let validation mint and register the new values.
            # Only explicitly-set fields are carried over, so unset fields stay unset in the copy.
            fields = {name: getattr(val, name) for name in val.model_fields_set}
            if new_id:
                fields.pop("id", None)
            if new_timestamp:
                fields.pop("timestamp", None)
            return type(val).__pydantic_validator__.validate_python(fields, context={**info.context, _CONSTRUCTION: True})
        return val

    @classmethod
    def _validate_gateway_struct(cls, val, handler, info: ValidationInfo):
        if isinstance(info.context, dict) and info.context.pop(_CONSTRUCTION, False):
            return handler(val)
        val = cls._scrub_identity(val, info)
        # An already-constructed model has no raw input to reshape, so "before" validators are skipped.
        if not isinstance(val, cls):
            val = cls.run_validators(val, mode="before")
            # Re-scrub: a before validator that rebuilds the input can otherwise reinstate the old id.
            val = cls._scrub_identity(val, info)
        model = handler(val)
        # Dispatch on the concrete type: a subclass instance in a base-annotated field is validated
        # against the base's schema, but must still run its own validators and hook.
        concrete = type(model)
        model = concrete.run_validators(model, mode="after")
        return concrete._validate_gateway_struct_after(model)

    @classmethod
    def __get_pydantic_core_schema__(cls, source_type, handler):
        schema = handler(source_type)
        # Generating the schema for a field annotated with a struct hands back that struct's own
        # already-wrapped schema, so wrapping unconditionally would run every validator once per
        # nesting level. The marker makes the wrap idempotent.
        if schema.get("metadata", {}).get(_WRAPPED_MARKER):
            return schema
        model_schema = schema
        while model_schema["type"] in ("function-before", "function-after", "function-wrap"):
            model_schema = model_schema["schema"]
        if model_schema["type"] == "model":
            model_schema["custom_init"] = False
        return core_schema.with_info_wrap_validator_function(
            function=cls._validate_gateway_struct,
            schema=schema,
            # No explicit serialization: the wrapped model schema already carries its own, and
            # overriding it leaves FastAPI unable to derive a response schema (every endpoint would
            # document as a bare object).
            metadata={_WRAPPED_MARKER: True},
        )


GatewayStructMixins = (GatewayLookupMixin, GatewayPydanticMixin, PerspectiveUtilityMixin)


def _to_naive_utc(value: datetime) -> datetime:
    """Normalize to a naive UTC datetime, the only shape a csp timestamp ever serialized as.

    A naive input is assumed to already be UTC.
    """
    if value.tzinfo is not None:
        return value.astimezone(UTC).replace(tzinfo=None)
    return value


class GatewayStruct(
    *GatewayStructMixins,
    BaseModel,
):
    """Convenience class composing the gateway mixins with a pydantic `BaseModel`.

    Provides id/timestamp fields, lookup/registry utilities, and pydantic
    integration, plus Perspective utilities.

    Deliberately a plain pydantic model rather than ccflow's `BaseModel`: a struct is data on the
    wire, so it wants neither the registry integration nor the ``type_`` discriminator that ccflow
    adds to every payload.
    """

    model_config = ConfigDict(
        # Retained from the csp.Struct era: ids arrive off the wire as bare numbers.
        coerce_numbers_to_str=True,
        extra="forbid",
        ser_json_timedelta="float",
        populate_by_name=True,
        arbitrary_types_allowed=True,
    )

    #: Fields made optional by ``_relax_required_fields`` rather than by a declared default.
    __gateway_implicit_fields__: ClassVar[frozenset[str]] = frozenset()

    id: IdType | None = None
    timestamp: datetime | None = None

    @classmethod
    def from_field_values(cls, **fields: Any) -> Self:
        """Validate field values without generating identities or registering model instances.

        Explicit identities and declared defaults are preserved. The same identity and lookup
        policy applies to nested models built from field values.
        """
        return cls.__pydantic_validator__.validate_python(fields, context={_CONSTRUCTION: True, _FIELD_VALUES: True})

    @field_serializer("timestamp", when_used="json")
    def _serialize_timestamp(self, value: datetime | None, info) -> str | None:
        # csp emitted naive UTC, and clients parse that shape. ``to_json`` is the exception: it stands
        # in for csp's own serializer, which preserved whatever offset the caller stored.
        if value is None:
            return None
        if isinstance(info.context, dict) and info.context.get(_PRESERVE_TZ):
            return value.isoformat()
        return _to_naive_utc(value).isoformat()

    @model_serializer(mode="wrap")
    def _drop_implicitly_unset(self, handler: Callable[[Any], dict[str, Any]], info) -> dict[str, Any]:
        """Omit fields that were never set and have no declared default.

        A model serializer rather than an ``exclude=`` argument so the rule also applies to structs
        nested inside another struct, which is where csp's unset fields mattered most: a payload round
        trips back through validation, and a ``None`` standing in for "absent" fails the field's own
        constraints.
        """
        data = handler(self)
        if self is None:
            # A null value for a struct-typed field still routes through that struct's serializer.
            return data
        by_alias = info.by_alias if info.by_alias is not None else self.model_config.get("serialize_by_alias", False)
        for name in self._implicitly_unset():
            field = type(self).model_fields[name]
            key = (field.serialization_alias or name) if by_alias else name
            data.pop(key, None)
        return data

    @classmethod
    def __pydantic_init_subclass__(cls, **kwargs: Any) -> None:
        super().__pydantic_init_subclass__(**kwargs)
        cls._relax_required_fields()

    @classmethod
    def _relax_required_fields(cls) -> None:
        """Default every field to ``None`` so declaring one without a default leaves it optional.

        csp.Struct had no notion of a required field -- an unset field simply had no value -- and the
        REST API inherited that: a payload may carry any subset of a struct's fields. Pydantic instead
        treats a field without a default as required, which would reject those payloads. Defaults are
        not themselves validated, so a ``None`` default coexists with constraints like ``Field(gt=0)``,
        which still apply to any value actually supplied. Use ``model_fields_set`` to tell a field the
        caller set from one that defaulted.
        """
        relaxed = set()
        enums_changed = False
        for name, field in cls.model_fields.items():
            annotation = enum_names_annotation(field.annotation)
            if annotation != field.annotation:
                field.annotation = annotation
                enums_changed = True
            if field.is_required():
                # Nullable, not merely defaulted: csp accepted an explicit ``None`` for a field it had
                # no value for, and callers pass one to mean "absent". Constraints stay attached to the
                # inner type so they still apply to a real value.
                try:
                    inner = Annotated[(field.annotation, *field.metadata)] if field.metadata else field.annotation
                    if not (isinstance(field.annotation, type) and issubclass(field.annotation, BaseModel)):
                        # A nested struct keeps rejecting an explicit None: csp had no value to stand
                        # in for a missing struct, and silently accepting one hides a real type error.
                        # Optional[] rather than `inner | None`: inner is a runtime value.
                        field.annotation = Optional[inner]  # noqa: UP045
                        field.metadata = []
                except TypeError:
                    # Not something typing can wrap (csp-normalized container shapes); a default alone
                    # still makes the field optional, it just will not accept an explicit None.
                    pass
                field.default = None
                relaxed.add(name)
        # A field relaxed on a base class is still implicit here.
        inherited = frozenset().union(*(getattr(base, "__gateway_implicit_fields__", frozenset()) for base in cls.__mro__[1:]))
        cls.__gateway_implicit_fields__ = frozenset(relaxed) | (inherited & cls.model_fields.keys())
        if relaxed or enums_changed:
            cls.model_rebuild(force=True, raise_errors=False)

    def _implicitly_unset(self) -> set[str]:
        """Fields that only exist because ``_relax_required_fields`` gave them a default.

        These are csp's "never set" fields, so they stay out of serialization. A field with a default
        the author actually declared is a different thing and is always reported. Identity fields
        also stay absent if neither supplied nor generated; an explicit None is still reported.
        """
        return type(self)._maybe_unset_fields() - self.model_fields_set

    @classmethod
    def _maybe_unset_fields(cls) -> frozenset[str]:
        """Every field `_implicitly_unset` can report for an instance of ``cls``."""
        fields = cls.model_fields
        return cls.__gateway_implicit_fields__ | {
            name for name in ("id", "timestamp") if name in fields and fields[name].default is None and fields[name].default_factory is None
        }

    @classmethod
    def _dump_json_list(cls, records: list[Self], native: bool = True) -> bytes | None:
        """Serialize records that are all exactly ``cls`` as a JSON array, byte-identical to dumping each.

        Each record would otherwise call back into Python through `_drop_implicitly_unset`, and
        usually `_serialize_timestamp`. Instead, consecutive records that leave the same fields unset
        go to pydantic-core in one call, with those fields as a native ``exclude``; `_serialize_timestamp`
        is also dropped for a run whose timestamps are all plain naive datetimes, which pydantic writes
        the same way. Nested structs keep both. Runs are capped at `_DUMP_CHUNK` records: one native
        call holds the GIL throughout, and the csp engine thread needs it to tick.

        Where the native encoder has a plan for ``cls`` (see `_Planner`) and ``native`` is set, it writes
        each chunk of `_DUMP_CHUNK` records without calling into Python, and a chunk it declines goes the
        way above.

        ``None`` when ``cls`` could serialize differently this way; see `_build_list_serializer`.
        """
        serializers = cls._list_serializers()
        if serializers is None:
            return None
        if native and _encode_native is not None and (plan := cls._native_plan()) is not None:
            pieces = []
            for start in range(0, len(records), _DUMP_CHUNK):
                chunk = list(records[start : start + _DUMP_CHUNK])
                pieces.append(_encode_native.dump(plan, chunk) or GatewayStruct._dump_json_list.__func__(cls, chunk, native=False)[1:-1])
            return b"[" + b",".join(pieces) + b"]"
        maybe_unset = cls._maybe_unset_fields()
        has_timestamp = "timestamp" in cls.model_fields
        pieces = [b"["]
        start, unset, plain = 0, None, True
        for i, record in enumerate(records):
            record_unset = maybe_unset - record.__pydantic_fields_set__
            if i > start and (record_unset != unset or i - start == _DUMP_CHUNK):
                pieces += (serializers[plain].to_json(records[start:i], exclude=unset or None)[1:-1], b",")
                start, plain = i, True
            unset = record_unset
            if plain and has_timestamp:
                timestamp = record.__dict__.get("timestamp")
                plain = timestamp is None or (type(timestamp) is datetime and timestamp.tzinfo is None)
        if records:
            pieces.append(serializers[plain].to_json(records[start:], exclude=unset or None)[1:-1])
        pieces.append(b"]")
        # Exact bytes pieces, so CPython copies them into the response without holding the GIL.
        return b"".join(pieces)

    @classmethod
    def _native_plan(cls) -> Any:
        """The native encoder's plan for records of exactly ``cls``, or None; rebuilt if pydantic rebuilds the core schema."""
        schema = cls.__pydantic_core_schema__
        cached = cls.__dict__.get("_gateway_native_plan")
        if cached is None or cached[0] is not schema:
            cached = cls._gateway_native_plan = (schema, _build_plan(schema) if _encodes_like_pydantic() else None)
        return cached[1]

    @classmethod
    def _list_serializers(cls) -> dict[bool, SchemaSerializer] | None:
        """The ``list[cls]`` serializers `_dump_json_list` uses, keyed by whether timestamps are plain.

        Built from ``cls``'s core schema, and rebuilt if pydantic rebuilds it.
        """
        schema = cls.__pydantic_core_schema__
        cached = cls.__dict__.get("_gateway_list_serializers")
        if cached is None or cached[0] is not schema:
            cached = cls._gateway_list_serializers = (schema, _build_list_serializer(cls, schema))
        return cached[1]

    @classmethod
    def __get_pydantic_json_schema__(cls, core_schema_, handler):
        if handler.mode == "serialization":
            schema, model = _unwrap_copy(core_schema_)
            if model.get("serialization", {}).get("function") is GatewayStruct._drop_implicitly_unset:
                # This wrapper only omits unset fields. Describe the underlying serializers so
                # enum names and reference definitions match the actual JSON output.
                del model["serialization"]
                return handler(schema)
        return handler(core_schema_)

    @classmethod
    def metadata(cls, typed: bool = False) -> dict[str, Any]:
        """The field types, in the shape csp's ``Struct.metadata`` returned."""
        return model_metadata(cls, typed=typed)

    def to_dict(self) -> dict[str, Any]:
        """The model as plain data, for callers written against csp's ``Struct.to_dict``."""
        return self.model_dump(mode="python")

    def to_json(self, default_fn: Callable[[Any], Any] | None = None) -> str:
        """The model as a JSON string, for callers written against csp's ``Struct.to_json``.

        ``default_fn`` maps values pydantic cannot serialize itself (numpy arrays, sets, locks), the
        role csp's ``default`` argument played.
        """
        return self.model_dump_json(fallback=default_fn, context={_PRESERVE_TZ: True})

    def copy(self, **kwargs: Any) -> "GatewayStruct":
        """A shallow copy, matching csp's ``Struct.copy`` rather than pydantic's deprecated one."""
        return self.model_copy(**kwargs)


def _unwrap_copy(schema: dict) -> tuple[dict, dict]:
    """Copy ``schema`` down through its validator wrappers, which carry no serialization of their own.

    Returns the copied top and the copied first schema that is not such a wrapper. Only that path is
    copied, so the rest of the schema (field defaults included) is shared, never duplicated.
    """
    top = node = dict(schema)
    while node.get("type", "").startswith("function-") and node.get("serialization") is None:
        node["schema"] = dict(node["schema"])
        node = node["schema"]
    return top, node


#: Records per native serializer call in `GatewayStruct._dump_json_list`; bounds how long one call holds the GIL.
_DUMP_CHUNK = 5_000

#: Serializers that leave a ``None`` alone, so skipping them for an unset field changes nothing.
_NONE_SAFE_SERIALIZERS = (GatewayStruct._drop_implicitly_unset, GatewayStruct._serialize_timestamp)


def _serializers_reached_by_none(schema: dict, definitions: dict) -> list:
    """The serializer functions a ``None`` value meets on its way through a field's schema."""
    found = []
    while True:
        if "serialization" in schema:
            found.append(schema["serialization"].get("function"))
        kind = schema.get("type", "")
        if kind == "definition-ref":
            schema = definitions[schema["schema_ref"]]
        elif kind in ("default", "function-before", "function-after", "function-wrap"):
            schema = schema["schema"]
        else:
            # ``nullable`` writes the None itself, and anything else (a model included) stops here.
            return found


def _is_plain_timestamp(field: dict) -> bool:
    """Whether the ``timestamp`` field is GatewayStruct's own: optional, plain datetime, our serializer."""
    schema = field.get("schema", {})
    inner = schema.get("schema", {})
    return (
        schema.get("type") == "default"
        and schema.get("serialization", {}).get("function") is GatewayStruct._serialize_timestamp
        and inner.get("type") == "nullable"
        and "serialization" not in inner
        and inner.get("schema", {}).get("type") == "datetime"
        and "serialization" not in inner["schema"]
    )


def _build_list_serializer(cls: type[GatewayStruct], schema: dict) -> dict[bool, SchemaSerializer] | None:
    """Serializers for `GatewayStruct._dump_json_list`, or ``None`` where it could change the output.

    Excluding unset fields natively differs from `_drop_implicitly_unset`'s popping when a serializer
    would see an unset field's ``None``, when two fields or a computed field share an output key, or
    when extra fields can share one; and stripping `_drop_implicitly_unset` is only sound when it is
    the struct's own. A struct with its own ``type_adapter`` may serialize differently altogether.
    Any shape this does not recognise also yields ``None``.
    """
    own_adapter = getattr(cls.type_adapter, "__func__", None) is not GatewayStruct.type_adapter.__func__
    if cls._implicitly_unset is not GatewayStruct._implicitly_unset or own_adapter:
        return None
    root, definitions = (schema["schema"], schema["definitions"]) if schema.get("type") == "definitions" else (schema, None)
    definitions_by_ref = {d["ref"]: d for d in definitions or ()}
    root, model = _unwrap_copy(root)
    if model.get("type") != "model" or model.get("serialization", {}).get("function") is not GatewayStruct._drop_implicitly_unset:
        return None
    model["schema"], model_fields = _unwrap_copy(model["schema"])
    fields = model_fields.get("fields")
    extra = model_fields.get("extra_behavior") or (model.get("config") or {}).get("extra_fields_behavior")
    if model_fields.get("type") != "model-fields" or fields is None or extra == "allow":
        return None
    by_alias = bool(cls.model_config.get("serialize_by_alias", False))
    keys = [(field.get("serialization_alias") or name) if by_alias else name for name, field in fields.items()]
    keys += [
        (computed.get("alias") or computed["property_name"]) if by_alias else computed["property_name"]
        for computed in model_fields.get("computed_fields") or ()
    ]
    if len(set(keys)) != len(keys):
        return None
    for name in cls._maybe_unset_fields():
        if any(fn not in _NONE_SAFE_SERIALIZERS for fn in _serializers_reached_by_none(fields[name]["schema"], definitions_by_ref)):
            return None

    del model["serialization"]
    config = model.get("config")

    def build(list_root: dict) -> SchemaSerializer:
        list_schema = core_schema.list_schema(list_root)
        if definitions is not None:
            list_schema = core_schema.definitions_schema(list_schema, definitions)
        serializer = SchemaSerializer(list_schema, config)
        return _BoundSerializer(serializer, _BY_ALIAS_UNSET)

    serializers = {False: build(root)}
    if "timestamp" in fields and _is_plain_timestamp(fields["timestamp"]) and (config or {}).get("ser_json_temporal", "iso8601") == "iso8601":
        # A plain naive datetime serializes natively exactly as `_serialize_timestamp` writes it.
        plain_root, plain_model = _unwrap_copy(root)
        plain_model["schema"], plain_fields = _unwrap_copy(plain_model["schema"])
        timestamp = dict(fields["timestamp"])
        timestamp["schema"] = {k: v for k, v in timestamp["schema"].items() if k != "serialization"}
        plain_fields["fields"] = {**fields, "timestamp": timestamp}
        serializers[True] = build(plain_root)
    else:
        serializers[True] = serializers[False]
    return serializers


#: What ``TypeAdapter.dump_json`` passes for ``by_alias`` when the caller does not: ``None`` lets each
#: model, nested ones included, apply its own ``serialize_by_alias``. pydantic-core before 2.33 takes
#: only a bool there, and defaults it to True where ``TypeAdapter`` passed False.
_BY_ALIAS_UNSET = inspect.signature(TypeAdapter.dump_json).parameters["by_alias"].default


class _BoundSerializer:
    """A `SchemaSerializer` with ``by_alias`` fixed, so every call matches a per-record ``TypeAdapter``."""

    __slots__ = ("_by_alias", "_serializer")

    def __init__(self, serializer: SchemaSerializer, by_alias: bool | None) -> None:
        self._serializer = serializer
        self._by_alias = by_alias

    def to_json(self, records: list, exclude: set[str] | None) -> bytes:
        return self._serializer.to_json(records, by_alias=self._by_alias, exclude={"__all__": exclude} if exclude else None)


class _Unsupported(Exception):
    """A shape the native encoder does not write, or not provably as pydantic does."""


def _build_plan(schema: dict) -> Any:
    """The native encoder's compiled plan for records of a struct with core ``schema``, or None where it has none."""
    try:
        return _encode_native.compile(_Planner(schema).root())
    except _Unsupported:
        return None


def _json_mode(config: dict, kind: str) -> str:
    """How ``config`` writes a float, or a value of temporal core schema type ``kind``, in JSON."""
    if kind == "float":
        return config.get("ser_json_inf_nan", "null")
    if kind == "timedelta" and "ser_json_temporal" not in config:
        # pydantic-core: `ser_json_temporal`, where set, overrides `ser_json_timedelta`.
        return {"float": "seconds"}.get(config.get("ser_json_timedelta", "iso8601"), "iso8601")
    return config.get("ser_json_temporal", "iso8601")


def _writes_enum_name(function: Any) -> bool:
    """Whether a plain serializer is one that writes an enum member as its name, which needs no Python to repeat."""
    return function is CspEnum._serialize or (isinstance(function, operator.attrgetter) and repr(function) == "operator.attrgetter('name')")


class _Planner:
    """Walks a struct's core schema into the nested tuples the native encoder's ``compile`` takes.

    A plan gives each field's output key and how the encoder writes its value, named after the core schema type
    it is written as. A struct with any field of another kind, or one not provably written as pydantic writes it,
    has no plan. Whatever is finite is asked of pydantic instead of re-derived: each enum member is written here.
    """

    def __init__(self, schema: dict) -> None:
        self._root, definitions = (schema["schema"], schema["definitions"]) if schema.get("type") == "definitions" else (schema, ())
        self._definitions = {definition["ref"]: definition for definition in definitions}
        # Refs being expanded: a recursive type has no plan.
        self._active: set[str] = set()
        self._config: dict = {}

    def root(self) -> tuple:
        # A model: `_list_serializers` has checked.
        model = _unwrap_copy(self._root)[1]
        self._config = model.get("config") or {}
        return self._model(model)

    def _mode(self, config: dict, kind: str) -> str:
        # Inside a nested struct, which pydantic writes through a wrap serializer, a value is written by its own
        # model's config or by the outermost one depending on the path, so a plan only covers models that agree.
        mode = _json_mode(config, kind)
        if mode != _json_mode(self._config, kind):
            raise _Unsupported(kind)
        return mode

    def _node(self, schema: dict, config: dict) -> tuple:
        if schema.get("type") == "definition-ref" and "serialization" not in schema:
            # A missing definition leaves the ref, which has no plan.
            schema = self._definitions.get(schema["schema_ref"], schema)
        ref = schema.get("ref")
        if ref is not None:
            if ref in self._active:
                raise _Unsupported("recursive")
            self._active.add(ref)
        node = self._expand(schema, config)
        # `_Unsupported` abandons the whole plan, so needs no clean-up.
        self._active.discard(ref)
        return node

    def _expand(self, schema: dict, config: dict) -> tuple:
        kind = schema.get("type")
        if kind == "model":
            return self._model(schema)
        if "serialization" in schema or kind == "enum":
            return self._enum(schema, config)
        if kind in ("default", "function-before", "function-after", "function-wrap"):
            # Validators only, written as the schema they wrap.
            return self._node(schema["schema"], config)
        if kind in ("str", "int", "bool"):
            return (kind,)
        if kind in ("float", "any"):
            return (kind, self._mode(config, "float"))
        if kind in ("datetime", "date", "time", "timedelta"):
            if self._mode(config, kind) != ("seconds" if kind == "timedelta" else "iso8601"):
                raise _Unsupported(kind)
            return (kind,)
        if kind == "nullable":
            return (kind, self._node(schema["schema"], config))
        if kind == "list":
            return (kind, self._node(schema.get("items_schema") or core_schema.any_schema(), config))
        if kind == "dict":
            keys = schema.get("keys_schema")
            if keys is None or keys.get("type") != "str" or "serialization" in keys:
                raise _Unsupported("dict keys")
            return (kind, self._node(schema.get("values_schema") or core_schema.any_schema(), config))
        raise _Unsupported(kind)

    def _model(self, schema: dict) -> tuple:
        cls = schema["cls"]
        config = schema.get("config") or {}
        by_alias = bool(config.get("serialize_by_alias", False))
        serialization = schema.get("serialization")
        if serialization is None:
            maybe_unset = frozenset()
        elif (
            serialization.get("type") == "function-wrap"
            and serialization.get("function") is GatewayStruct._drop_implicitly_unset
            and cls._implicitly_unset is GatewayStruct._implicitly_unset
            # `_drop_implicitly_unset` picks keys by the model config, pydantic by the core one.
            and bool(cls.model_config.get("serialize_by_alias", False)) == by_alias
        ):
            maybe_unset = cls._maybe_unset_fields()
        else:
            raise _Unsupported("model serializer")
        fields_schema = _unwrap_copy(schema["schema"])[1]
        if (
            "allow" in (config.get("extra_fields_behavior"), schema.get("extra_behavior"), fields_schema.get("extra_behavior"))
            or fields_schema.get("type") != "model-fields"
            or fields_schema.get("computed_fields")
        ):
            raise _Unsupported("model fields")
        fields, keys = [], []
        for name, field in fields_schema["fields"].items():
            if field.get("serialization_exclude_if") is not None:
                raise _Unsupported(name)
            key = (field.get("serialization_alias") or name) if by_alias else name
            keys.append(key)
            if field.get("serialization_exclude"):
                fields.append((name, None, False, None))
            elif serialization is not None and name == "timestamp" and _is_plain_timestamp(field):
                fields.append((name, key, name in maybe_unset, ("timestamp",)))
            else:
                fields.append((name, key, name in maybe_unset, self._node(field["schema"], config)))
        # Dropping an unset field pops its key, which would also drop another field written under it.
        if len(set(keys)) != len(keys):
            raise _Unsupported("shared key")
        return ("model", cls, tuple(fields))

    def _enum(self, schema: dict, config: dict) -> tuple:
        serialization = schema.get("serialization")
        if serialization is None:
            members = schema["members"]
            # pydantic infers a value with the outermost config, which a plan built per model cannot see; and a float
            # could be written differently by inference inside a nested struct. These are written alike everywhere.
            if not all(type(v) in (str, bool, int, type(None)) for v in (m.value for m in members)):
                raise _Unsupported("enum value")
        elif serialization.get("type") == "function-plain" and _writes_enum_name(serialization.get("function")):
            members = self._members(schema)
        else:
            raise _Unsupported("serializer")
        if self._definitions:
            schema = core_schema.definitions_schema(schema, list(self._definitions.values()))
        try:
            serializer = SchemaSerializer(schema, config)
            fragments = tuple(serializer.to_json(member, warnings="error") for member in members)
        except Exception:  # noqa: BLE001
            raise _Unsupported("enum member") from None
        return ("enum", tuple(members), fragments)

    def _members(self, schema: dict) -> list:
        """The members an enum schema with a name serializer validates to; pydantic writes each, so any will do."""
        kind = schema.get("type")
        if kind == "enum":
            return schema["members"]
        if kind == "union":
            for choice in schema["choices"]:
                choice = choice[0] if isinstance(choice, tuple) else choice
                if choice.get("type") == "definition-ref":
                    choice = self._definitions.get(choice["schema_ref"], {})
                if choice.get("type") in ("enum", "union"):
                    return self._members(choice)
        if kind == "function-before":
            # csp.Enum validates through its own classmethod.
            owner = getattr(schema.get("function", {}).get("function"), "__self__", None)
            if isinstance(owner, type) and issubclass(owner, CspEnum):
                return list(owner.__members__.values())
        raise _Unsupported("enum members")


@cache
def _encodes_like_pydantic() -> bool:
    """Whether the native encoder writes values as the installed pydantic-core does, checked once per process.

    pydantic-core formats numbers and strings with the serde_json it was built with, which need not be the one
    the extension was built with. The probe has every kind the encoder formats itself, and the values easiest to
    get wrong; enum members it copies from pydantic.
    """

    class _Probe(GatewayStruct):
        floats: list[float]
        ints: list[int]
        texts: list[str]
        flags: list[bool]
        datetimes: list[datetime]
        dates: list[date]
        times: list[time]
        timedeltas: list[timedelta]
        mapping: dict[str, Any]

    floats = [0.0, -0.0, 1.0, 0.1, 1 / 3, 2 / 3, 1e15, 1e16, 1e17, 1e21, 1e22, 1e-4, 1e-5, 1e-7, 2.5e-5, 123456.789, 9007199254740993.0]
    floats += [5e-324, 2.2250738585072014e-308, 1.7976931348623157e308, -1.5e300, math.nan, math.inf, -math.inf]
    texts = ["", "plain", '"\\/', "".join(map(chr, range(32))), "\x7f", "é", "  ", "😀", "日本"]
    offsets = (UTC, timezone(timedelta(hours=5, minutes=30)), timezone(-timedelta(minutes=30)), timezone(timedelta(hours=23, minutes=59)))
    datetimes = [datetime(1, 1, 1), datetime(9999, 12, 31, 23, 59, 59, 999999), datetime(2026, 12, 4, 1, 2, 3, 40)]
    datetimes += [datetime(2020, 2, 29, 12, 0, 0, 500, tzinfo=tz) for tz in offsets]
    timedeltas = [timedelta(0), timedelta(days=-1, microseconds=1), timedelta(seconds=1.5), timedelta.max, timedelta.min]
    records = [
        _Probe.from_field_values(
            id="1",
            timestamp=datetime(2026, 1, 1, 0, 0, 0, 1),
            floats=floats,
            ints=[0, -1, 2**63 - 1, -(2**63)],
            texts=texts,
            flags=[True, False],
            datetimes=datetimes,
            dates=[date(1, 1, 1), date(999, 12, 31), date(2024, 2, 29)],
            times=[time(0, 0), time(23, 59, 59, 999999), time(1, 2, 3, 4)],
            timedeltas=timedeltas,
            mapping={"a": [1, 2.5, None, True, "x"], "": {"\n": (1, -0.0)}},
        ),
        _Probe.from_field_values(timestamp=datetime(2020, 1, 1, 0, 30, tzinfo=timezone(timedelta(hours=-5)))),
        _Probe.from_field_values(id="3", timestamp=None),
    ]
    plan = _build_plan(_Probe.__pydantic_core_schema__)
    return plan is not None and _encode_native.dump(plan, records) == b",".join(record.type_adapter().dump_json(record) for record in records)


def is_gateway_struct_like(cls) -> bool:
    """Strict check: requires all gateway mixins and a pydantic `BaseModel`.

    Returns True only if `cls` is a `BaseModel` subclass AND also
    subclasses `GatewayLookupMixin`, `GatewayPydanticMixin`, and
    `PerspectiveUtilityMixin`.
    """
    if not isinstance(cls, type):
        return False
    # Shortcut for explicit GatewayStruct
    if issubclass(cls, GatewayStruct):
        return True
    try:
        return (
            issubclass(cls, BaseModel)
            and issubclass(cls, GatewayLookupMixin)
            and issubclass(cls, GatewayPydanticMixin)
            and issubclass(cls, PerspectiveUtilityMixin)
        )
    except TypeError:
        return False


def type_adapter_for(obj):
    """Return a pydantic ``TypeAdapter`` able to serialize ``obj``.

    ``GatewayStruct`` carries its own cached ``type_adapter``, but a channel is
    free to carry a plain pydantic model, and those do not. Falling back to an
    adapter built from the model's own type lets such a channel be served over
    REST instead of failing inside the response path.

    The fallback is deliberately limited to pydantic models. Anything else
    still raises ``AttributeError``, because reaching this function with, say,
    a ``str`` means a caller mishandled a container, and serializing it would
    turn that mistake into quietly wrong output.
    """
    own = getattr(obj, "type_adapter", None)
    if callable(own):
        return own()

    from pydantic import BaseModel, TypeAdapter

    if not isinstance(obj, BaseModel):
        # AttributeError, not TypeError: this is the error callers already see
        # and the response path already documents, so the contract is kept.
        raise AttributeError(f"{type(obj).__name__!r} object has no attribute 'type_adapter'")  # noqa: TRY004

    cls = type(obj)
    cached = _TYPE_ADAPTERS.get(cls)
    if cached is None:
        cached = TypeAdapter(cls)
        _TYPE_ADAPTERS[cls] = cached
    return cached
