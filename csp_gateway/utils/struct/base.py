import inspect
import sys
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from typing import Annotated, Any, ClassVar, Literal, Optional, Self, TypeVar

from pydantic import BaseModel, ConfigDict, TypeAdapter, ValidationInfo, WrapValidator, field_serializer, model_serializer, model_validator
from pydantic_core import SchemaSerializer, core_schema

from ..exceptions import LookupConflict
from ..id_generator import get_counter
from .enum_serialization import enum_names_annotation
from .psp import model_metadata
from .psp_rows import is_row_type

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
    "forget_type_adapter",
    "global_lookup",
    "has_type_adapter",
    "incoming",
    "is_gateway_struct_like",
    "json_type",
    "register_lookup",
    "type_adapter_for",
    "type_adapter_of",
    "validate_incoming",
)

T = TypeVar("T")

# Global registry: maps ID -> instance for all GatewayLookupMixin instances
_global_registry: dict[str, Any] = {}

# Class-specific registry: maps (class, ID) -> instance
_class_registry: dict[tuple, Any] = {}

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
            other = claimed.get(record.id, _global_registry.get(record.id))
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
    if cls is not None:
        return _class_registry.get((cls, id))
    return _global_registry.get(id)


def register_lookup(record: Any, id: Any) -> None:
    """Register a record for lookup by `id`, as text.

    For a record whose channel says what its id is, where a `GatewayStruct` registers itself when it is
    made. Such an id is a key the records of the channel share, not one made for each record, so the
    latest record of a type with an id is the one found by it. It is found by id alone only where no
    record of another type has that id already: it does not take over an id that is not its own type's.
    """
    key = str(id)
    with _CLAIM_LOCK:
        _class_registry[(type(record), key)] = record
        held = _global_registry.get(key)
        if held is None or type(held) is type(record):
            _global_registry[key] = record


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
                _global_registry[id] = self
                _class_registry[(type(self), id)] = self

    def _unregister(self) -> None:
        id = getattr(self, "id", None)
        if _global_registry.get(id) is self:
            del _global_registry[id]
        if _class_registry.get((type(self), id)) is self:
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
        return _class_registry.get((cls, id))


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


GatewayStructMixins = (GatewayLookupMixin, GatewayPydanticMixin)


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
    integration.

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
    def _dump_json_list(cls, records: list[Self]) -> bytes | None:
        """Serialize records that are all exactly ``cls`` as a JSON array, byte-identical to dumping each.

        Each record would otherwise call back into Python through `_drop_implicitly_unset`, and
        usually `_serialize_timestamp`. Instead, consecutive records that leave the same fields unset
        go to pydantic-core in one call, with those fields as a native ``exclude``; `_serialize_timestamp`
        is also dropped for a run whose timestamps are all plain naive datetimes, which pydantic writes
        the same way. Nested structs keep both. Runs are capped at `_DUMP_CHUNK` records: one native
        call holds the GIL throughout, and the csp engine thread needs it to tick.

        ``None`` when ``cls`` could serialize differently this way; see `_build_list_serializer`.
        """
        serializers = cls._list_serializers()
        if serializers is None:
            return None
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


def is_gateway_struct_like(cls) -> bool:
    """Strict check: requires all gateway mixins and a pydantic `BaseModel`.

    Returns True only if `cls` is a `BaseModel` subclass AND also
    subclasses `GatewayLookupMixin` and `GatewayPydanticMixin`.
    """
    if not isinstance(cls, type):
        return False
    # Shortcut for explicit GatewayStruct
    if issubclass(cls, GatewayStruct):
        return True
    try:
        return issubclass(cls, BaseModel) and issubclass(cls, GatewayLookupMixin) and issubclass(cls, GatewayPydanticMixin)
    except TypeError:
        return False


class _MsgspecJson:
    """What makes pydantic validate and serialize a ``msgspec.Struct`` type, which it has no schema for, through msgspec."""

    def __init__(self, typ: type) -> None:
        self._typ = typ

    def __get_pydantic_core_schema__(self, source: Any, handler: Any) -> dict:
        import msgspec

        typ = self._typ

        def validate(value: Any) -> Any:
            if isinstance(value, typ):
                return value
            try:
                # With text keys read as the key's type, as the keys of a JSON object are all text.
                return msgspec.convert(value, typ, str_keys=True)
            except msgspec.ValidationError as error:
                # A ValueError is what pydantic reports as a validation error, and the REST API as a 422.
                raise ValueError(str(error)) from error

        return core_schema.no_info_plain_validator_function(
            validate, serialization=core_schema.plain_serializer_function_ser_schema(msgspec.to_builtins)
        )

    def __get_pydantic_json_schema__(self, schema: dict, handler: Any) -> dict:
        import msgspec

        return _inline_definitions(msgspec.json.schema(self._typ))


def _inline_definitions(schema: dict) -> dict:
    """A JSON schema with each reference into its own ``$defs`` replaced by the definition, so it stands alone inside another.

    What is not JSON is made so: a set or tuple, as a default can be, becomes a list, and any other value text.
    """
    definitions = schema.pop("$defs", {})

    def inline(node: Any, within: tuple[str, ...] = ()) -> Any:
        if isinstance(node, (list, tuple, set, frozenset)):
            return [inline(item, within) for item in node]
        if not isinstance(node, dict):
            return node if isinstance(node, (str, int, float, bool, type(None))) else str(node)
        name = node.get("$ref", "").removeprefix("#/$defs/")
        if name in definitions:
            # A type that holds itself cannot be written out in full: its inner occurrences are any object.
            return {"type": "object"} if name in within else inline(definitions[name], (*within, name))
        out = {key: inline(value, within) for key, value in node.items()}
        if isinstance(out.get("discriminator"), dict):
            # Its mapping is of references to the definitions, which are no longer there to refer to.
            out["discriminator"].pop("mapping", None)
        return out

    return inline(schema)


_JSON_TYPES: dict = {}


def json_type(typ: Any) -> Any:
    """`typ` as pydantic takes it, for validation and for JSON.

    Itself for a type pydantic has a schema for, as it does for its own models, dataclasses and
    ``csp.Struct``. A ``msgspec.Struct`` type is given what makes pydantic read and write it through msgspec.
    """
    msgspec = sys.modules.get("msgspec")
    if msgspec is None or not isinstance(typ, type) or not issubclass(typ, msgspec.Struct):
        return typ
    wrapped = _JSON_TYPES.get(typ)
    if wrapped is None:
        wrapped = _JSON_TYPES[typ] = Annotated[typ, _MsgspecJson(typ)]
    return wrapped


def has_type_adapter(cls: Any) -> bool:
    """Whether `type_adapter_of` gives an adapter for `cls`: a record type whose fields can be read, or a type with a pydantic schema of its own."""
    return isinstance(cls, type) and (
        callable(getattr(cls, "type_adapter", None)) or is_row_type(cls) or hasattr(cls, "__get_pydantic_core_schema__")
    )


def type_adapter_of(cls: type) -> TypeAdapter:
    """Return a pydantic ``TypeAdapter`` for the records of a channel's type.

    A type's own ``type_adapter``, as ``GatewayStruct`` and ``csp.Struct`` have, or else one built from
    the type: see `json_type`. Raises ``AttributeError`` for a type that is neither a record type
    whose fields can be read nor one with a pydantic schema of its own: see `type_adapter_for`.
    """
    own = getattr(cls, "type_adapter", None)
    if callable(own):
        return own()
    cached = _TYPE_ADAPTERS.get(cls)
    if cached is None:
        if not has_type_adapter(cls):
            # AttributeError, not TypeError: this is the error callers already see
            # and the response path already documents, so the contract is kept.
            raise AttributeError(f"{cls.__name__!r} object has no attribute 'type_adapter'")
        cached = _TYPE_ADAPTERS[cls] = TypeAdapter(json_type(cls))
    return cached


def forget_type_adapter(cls: type) -> None:
    """Have the adapter of a type built again when it is next asked for, as one built before the types it refers to were defined has to be."""
    _TYPE_ADAPTERS.pop(cls, None)


def type_adapter_for(obj):
    """Return a pydantic ``TypeAdapter`` able to serialize ``obj``.

    ``GatewayStruct`` and ``csp.Struct`` carry their own cached ``type_adapter``. A channel is free to
    carry a plain pydantic model, a dataclass, a ``msgspec.Struct``, or any type that gives pydantic a
    schema for itself, and those do not, so an adapter is built from the record's type.

    Anything else still raises ``AttributeError``, because reaching this function with, say,
    a ``str`` means a caller mishandled a container, and serializing it would
    turn that mistake into quietly wrong output.
    """
    own = getattr(obj, "type_adapter", None)
    if callable(own):
        return own()
    return type_adapter_of(type(obj))
