import asyncio
import sys
import warnings
from collections import defaultdict, deque
from contextlib import contextmanager
from datetime import datetime
from enum import Enum as PyEnum
from logging import getLogger
from typing import (
    TYPE_CHECKING,
    Annotated,
    Any,
    NamedTuple,
    TypeVar,
    get_args,
    get_origin,
)

import csp
from csp import Enum as CspEnum, ts
from csp.impl.genericpushadapter import GenericPushAdapter
from csp.impl.types.container_type_normalizer import ContainerTypeNormalizer
from csp.impl.types.tstype import TsType, isTsType
from csp.impl.wiring.delayed_edge import DelayedEdge, _UnsetNodedef
from csp.impl.wiring.edge import Edge
from csp.impl.wiring.feedback import FeedbackInputDef, FeedbackOutputDef
from pydantic import BaseModel, ConfigDict, PrivateAttr, create_model
from pydantic._internal._model_construction import ModelMetaclass

from csp_gateway.utils import (
    GatewayException,
    GatewayLookupMixin,
    NoProviderException,
    enum_by_name,
    forget_type_adapter,
    get_dict_basket_key_type,
    get_dict_basket_value_tstype,
    get_dict_basket_value_type,
    has_type_adapter,
    is_dict_basket,
    is_gateway_struct_like,
    is_list_basket,
    json_type,
    register_lookup,
    type_adapter_of,
)
from csp_gateway.utils.struct.psp_rows import is_row_type, row_fields

from .futures import (
    ConcurrentFutureAdapter,
    named_on_request_node,
    named_on_request_node_dict_basket,
    named_wait_for_next_node,
    named_wait_for_next_node_dict_basket,
)
from .identity import Identity
from .snapshot import Snapshot
from .stage import Stage, _StageManager, apply_stage_requests, build_staging_node
from .state import State, _StateManager, build_track_state_node

if TYPE_CHECKING:
    from csp_gateway.utils import Query


# TODO: Python 3.10 reintroduces types.NoneType
_NONE_TYPE = type(None)
_CSP_ENGINE_CYCLE_TIMESTAMP_FIELD = "csp_engine_timestamp"

log = getLogger(__name__)


class _StateSpec(NamedTuple):
    """Describes a state collection attached to a Channels instance.

    ``source_field`` is the channel name whose edge feeds the state, or None
    when the state was registered via ``set_state`` with a raw edge.
    """

    source_field: str | None
    keyby: str | tuple[str, ...]
    indexer: str | int | None = None


class _SendChannelDescriptor(NamedTuple):
    channel: str
    model: Any
    is_dict_basket: bool
    keys: list[str]


def _normalize_keyby(keyby: str | tuple[str, ...] | list) -> tuple[str, ...]:
    if isinstance(keyby, (list, tuple)):
        return tuple(keyby)
    return (keyby,)


def _has_indexer(indexer) -> bool:
    # Preserve the legacy empty-string sentinel while accepting zero-valued keys.
    return indexer not in (None, "")


class _SnapshotModelBaseClass(BaseModel):
    model_config = ConfigDict(arbitrary_types_allowed=True, extra="forbid", coerce_numbers_to_str=True)


def _recursive_remove_enums(vals_dict):
    for k, v in list(vals_dict.items()):
        is_enum_key = isinstance(k, (PyEnum, CspEnum))
        is_dict_value = isinstance(v, dict)
        if is_enum_key:
            v = vals_dict.pop(k)
            k = k.name
        if is_dict_value:
            v = _recursive_remove_enums(v)
        if is_enum_key or is_dict_value:
            vals_dict[k] = v
    return vals_dict


def _get_ts_pydantic_field_type(outer_type):
    # TODO: we only store Gateway Structs and Lists with Gateway Structs
    if is_dict_basket(outer_type):
        # dict baskets, ensure key is enum and then process value
        # Snapshots record enum basket keys by name, so the model has to read them back by name.
        key_type = enum_by_name(get_args(outer_type)[0])
        ts_type = get_args(outer_type)[1].typ
        normalized_type = ContainerTypeNormalizer.normalize_type(ts_type)
        is_list = get_origin(normalized_type) is list
        if is_list:
            ts_type = get_args(normalized_type)[0]

        if isinstance(ts_type, type) and is_gateway_struct_like(ts_type):
            if is_list:
                return (
                    dict[key_type, list[ts_type]] | None,
                    None,
                )
            else:
                return (
                    dict[key_type, ts_type] | None,
                    None,
                )

    # if origin_type is dict then its not a ts type
    elif isTsType(outer_type):
        ts_type = outer_type.typ
        normalized_type = ContainerTypeNormalizer.normalize_type(ts_type)
        is_list = get_origin(normalized_type) is list
        if is_list:
            ts_type = get_args(normalized_type)[0]
        # Other record types are served by the web APIs too; they are only left out of snapshots
        if not has_type_adapter(ts_type) and not (isinstance(ts_type, type) and issubclass(ts_type, State)):
            warnings.warn(
                (
                    "GatewayChannels received a type that is not a pydantic model, dataclass, csp.Struct or msgspec.Struct, "
                    f"this channel will not be available via web APIs: {ts_type}"
                ),
                stacklevel=1,
            )
        if isinstance(ts_type, type) and is_gateway_struct_like(ts_type):
            if is_list:
                return (
                    list[ts_type] | None,
                    None,
                )
            else:
                return (
                    ts_type | None,
                    None,
                )


def _held_record_types(annotation) -> list[type]:
    """The record types in an annotation: itself, or those it is an optional, a union or a container of."""
    if get_origin(annotation) is Annotated:
        annotation = get_args(annotation)[0]
    if isinstance(annotation, type):
        return [annotation] if is_row_type(annotation) else []
    return [held for arg in get_args(annotation) for held in _held_record_types(arg)]


def _not_read_back(record_type: type, within: frozenset = frozenset()) -> str | None:
    """Why a snapshot of a record type could not be replayed, where that can be told from the type, or None.

    A snapshot is written from a record and read back by validating what was written. This catches the
    types for which those differ whatever the record holds. It cannot catch a record that holds a value
    its own type would not accept, as a record made without validation can.
    """
    if isinstance(record_type, type) and issubclass(record_type, BaseModel):
        config = record_type.model_config
        by_name = config.get("populate_by_name") or config.get("validate_by_name")
        for field_name, info in record_type.model_fields.items():
            if info.exclude:
                return f"its field {field_name!r} is left out of what is written"
            written_as = (info.serialization_alias or info.alias or field_name) if config.get("serialize_by_alias", False) else field_name
            read_as = set()
            if info.validation_alias is None and info.alias is None:
                read_as.add(field_name)
            else:
                if by_name:
                    read_as.add(field_name)
                alias = info.validation_alias if info.validation_alias is not None else info.alias
                # Any other alias, a choice of several or a path into the data, is not one name to compare with.
                if isinstance(alias, str) and config.get("validate_by_alias", True):
                    read_as.add(alias)
            if written_as not in read_as:
                return f"its field {field_name!r} is written as {written_as!r} and read as {sorted(read_as) or 'none'}: set populate_by_name=True on the model"
        if record_type.model_computed_fields and config.get("extra") == "forbid":
            return f"its computed fields {sorted(record_type.model_computed_fields)} are written, and it forbids fields it does not have"
    # The record types it holds are written inside it, and read back the same way.
    for annotation in (row_fields(record_type) or {}).values():
        for held in _held_record_types(annotation):
            if held not in within and (reason := _not_read_back(held, within | {record_type})) is not None:
                return f"it holds a {held.__name__}, and {reason}"
    return None


def _marked_snapshot_field_type(name: str, field: str, outer_type):
    """What a channel marked ``Snapshot()`` is recorded as in a snapshot, as a pydantic field definition.

    For a channel whose records are not `GatewayStruct`, which `_get_ts_pydantic_field_type` leaves out.
    Raises for one whose records cannot be written as JSON, here and not when the first of them ticks.
    """
    if is_dict_basket(outer_type):
        key_type = enum_by_name(get_args(outer_type)[0])
        ts_type = get_args(outer_type)[1].typ
    elif isTsType(outer_type):
        key_type = None
        ts_type = outer_type.typ
    else:
        raise TypeError(f"{name}.{field} is marked Snapshot() and is not a time series")
    normalized_type = ContainerTypeNormalizer.normalize_type(ts_type)
    is_list = get_origin(normalized_type) is list
    if is_list:
        ts_type = get_args(normalized_type)[0]
    if not is_row_type(ts_type):
        raise TypeError(f"{name}.{field} is marked Snapshot(), and {ts_type!r} is not a pydantic model, dataclass, csp.Struct or msgspec.Struct")
    try:
        adapter = type_adapter_of(ts_type)
    except Exception as error:
        raise TypeError(f"{name}.{field} is marked Snapshot(), and {ts_type.__name__} cannot be written as JSON: {error}") from error
    if not getattr(adapter, "pydantic_complete", True):
        # Not kept: the type is complete once what it refers to is defined, and is then built again.
        forget_type_adapter(ts_type)
        raise TypeError(
            f"{name}.{field} is marked Snapshot(), and {ts_type.__name__} refers to a type that is not defined yet: define it before {name}"
        )
    if (reason := _not_read_back(ts_type)) is not None:
        raise TypeError(f"{name}.{field} is marked Snapshot(), and {ts_type.__name__} would not be read back as it is written: {reason}")
    value_type = list[json_type(ts_type)] if is_list else json_type(ts_type)
    return ((value_type if key_type is None else dict[key_type, value_type]) | None, None)


def _annotated_within(typ) -> tuple | None:
    """The metadata of the first ``Annotated`` in `typ` or its arguments, if there is one."""
    if get_origin(typ) is Annotated:
        return get_args(typ)[1:]
    for arg in get_args(typ):
        found = _annotated_within(arg)
        if found is not None:
            return found
    return None


def _reject_annotated_ts_types(name: str, field: str, annotation) -> None:
    """Raise for a channel declared ``ts[Annotated[T, marker]]``: markers go around the ``ts``, as ``Annotated[ts[T], marker]``.

    csp takes no ``Annotated`` type for a time series, and says so without naming the channel.
    """
    if isTsType(annotation):
        metadata = _annotated_within(annotation.typ)
        if metadata is not None:
            markers = ", ".join(map(repr, metadata))
            raise TypeError(
                f"{name}.{field} is declared with Annotated inside ts[...], which csp does not accept. "
                f"Put the markers around the time series instead: Annotated[ts[...], {markers}]"
            )
    else:
        for arg in get_args(annotation)[:1] if get_origin(annotation) is Annotated else get_args(annotation):
            _reject_annotated_ts_types(name, field, arg)


def _declared_annotations(namespace: dict) -> dict:
    """The annotations of a class body, from the namespace its metaclass is given, with those written as text evaluated.

    An annotation that cannot be evaluated yet is left out: pydantic resolves it later, and reports it if it cannot.
    """
    annotations = namespace.get("__annotations__")
    if annotations is None:
        # From Python 3.14 a class body's annotations are evaluated when asked for, by this function.
        annotate = namespace.get("__annotate_func__")
        if annotate is None:
            return {}
        import annotationlib

        try:
            annotations = annotationlib.call_annotate_function(annotate, annotationlib.Format.FORWARDREF)
        except TypeError as error:
            # csp refuses `ts[Annotated[...]]` as the annotation is evaluated, before the channel it is on is known.
            if "Argument to ts must" not in str(error):
                raise
            raise TypeError(
                f"{namespace.get('__qualname__', 'A channels class')} declares a channel with Annotated inside ts[...], which csp "
                f"does not accept. Put the markers around the time series instead, as Annotated[ts[...], marker]: {error}"
            ) from error
    module = sys.modules.get(namespace.get("__module__"))
    scope = {**(vars(module) if module is not None else {}), **namespace}
    out = {}
    for field, annotation in annotations.items():
        if isinstance(annotation, str):
            try:
                # An annotation of the class being defined, evaluated as typing.get_type_hints would.
                annotation = eval(annotation, scope)
            except Exception:  # noqa: BLE001, S112 -- any failure means the annotation is not ready to be read, which is pydantic's to report
                continue
        out[field] = annotation
    return out


def _remove_field_attributes(cls, processed_classes: set[type[BaseModel]]) -> None:
    processed_classes.add(cls)

    if hasattr(cls, "model_fields"):
        for field_name in cls.model_fields:
            delattr(cls, field_name)

    if hasattr(cls, "__bases__"):
        for base in cls.__bases__:
            if base not in processed_classes:
                processed_classes.add(base)
                _remove_field_attributes(base, processed_classes)


def _add_field_attributes(cls):
    if hasattr(cls, "model_fields"):
        for field_name in cls.model_fields:
            setattr(cls, field_name, field_name)


@csp.node
def _register_for_lookup(records: ts[object], identity: Identity):
    if csp.ticked(records):
        for record in records if isinstance(records, list) else (records,):
            id = identity.id_of(record)
            if id is not None:
                register_lookup(record, id)


class ChannelsMetaclass(ModelMetaclass):
    def __new__(mcs: Any, name: Any, bases: Any, namespace: Any, **kwargs: Any) -> Any:
        # pydantic 2 does not like when class level attributes shadow fields. It will use the class level attribute
        # values as default values for the child class, so we remove them first, then add them back later.
        modified_bases = set()
        for base in bases:
            _remove_field_attributes(base, modified_bases)

        for field, annotation in _declared_annotations(namespace).items():
            _reject_annotated_ts_types(name, field, annotation)

        cls = super().__new__(mcs, name, bases, namespace, **kwargs)
        for base in modified_bases:
            _add_field_attributes(base)

        _add_field_attributes(cls)
        ts_pydantic_field_types = {}
        declared_states: dict[str, _StateSpec] = {}
        declared_stages: list[str] = []
        stage_options: dict[str, Stage] = {}
        marked_snapshots: set[str] = set()
        for field_name, field_type in cls.model_fields.items():
            # Validate that timeseries types contain structs or list of structs
            outer_type = field_type.annotation
            ts_pydantic_field_type = _get_ts_pydantic_field_type(outer_type)
            if ts_pydantic_field_type is None and cls.markers(field_name, Snapshot):
                ts_pydantic_field_type = _marked_snapshot_field_type(name, field_name, outer_type)
                marked_snapshots.add(field_name)
            if ts_pydantic_field_type is not None:
                ts_pydantic_field_types[field_name] = ts_pydantic_field_type

            # Collect State(...) and Stage(...) markers from the channel's Annotated metadata.
            for meta in cls.markers(field_name, (State, Stage)):
                if isinstance(meta, State):
                    alias = meta._meta_alias or field_name
                    if alias in declared_states:
                        raise ValueError(
                            f"Duplicate state alias '{alias}' on {name}: already declared on field '{declared_states[alias].source_field}'"
                        )
                    declared_states[alias] = _StateSpec(
                        source_field=field_name,
                        keyby=_normalize_keyby(meta._meta_keyby),
                        indexer=meta._meta_indexer,
                    )
                elif isinstance(meta, Stage) and field_name not in declared_stages:
                    declared_stages.append(field_name)
                    stage_options[field_name] = meta

        cls._declared_states = declared_states
        cls._declared_stages = declared_stages
        cls._declared_stage_options = stage_options
        cls._marked_snapshots = frozenset(marked_snapshots)
        cls._declared_identities = {}
        for field_name, field_info in cls.model_fields.items():
            for meta in field_info.metadata:
                if any(meta is marker for marker in (Snapshot, Identity, Stage, State)):
                    raise TypeError(f"{name}.{field_name} is annotated with the class {meta.__name__}, and takes one made from it: {meta.__name__}()")
            identities = cls.markers(field_name, Identity)
            if len(identities) > 1:
                raise ValueError(f"{name}.{field_name} declares {len(identities)} Identity markers, and a channel takes one")
            if identities:
                outer_type = cls.model_fields[field_name].annotation
                element_type = get_dict_basket_value_type(outer_type) if is_dict_basket(outer_type) else getattr(outer_type, "typ", None)
                if get_origin(element_type) is list:
                    element_type = get_args(element_type)[0]
                held = _held_record_types(element_type)
                try:
                    identities[0].check(f"{name}.{field_name}", held[0] if len(held) == 1 else element_type)
                except TypeError as error:
                    if str(error).startswith(f"{name}.{field_name}"):
                        raise
                    raise TypeError(f"{name}.{field_name} declares {identities[0]!r}: {error}") from error
                cls._declared_identities[field_name] = identities[0]

        ts_pydantic_field_types[_CSP_ENGINE_CYCLE_TIMESTAMP_FIELD] = (datetime | None, None)
        dynamic_pydantic_model = create_model("_snapshot_model", __base__=_SnapshotModelBaseClass, **ts_pydantic_field_types)
        cls._snapshot_model = dynamic_pydantic_model
        return cls


class Channels(BaseModel, metaclass=ChannelsMetaclass):
    """Collection of Channels that gateway modules and users use to communicate with each other.

    Each channel is a csp time series ``TsType`` of an underlying struct type which represents the type of data
    being streamed on that channel. The ``GatewayChannels`` object serves as a streaming data catalog.

    The names of the channels match the names that are used via the different APIs, i.e. REST, WebSockets, Perspective, etc.
    It is expected that developers interact with channels through these APIs (or via get_channel/set_channel in csp).

    State collections are declared via ``Annotated[ts[X], State(keyby=..., indexer=..., alias=...)]``
    on a channel field (auto-wired from the channel's edge), or registered at module
    connect time via ``set_state(field_or_edge, keyby, indexer=None)``. State
    collections are exposed through the state part of the REST API and
    ``state``/``query`` helpers.
    """

    # Populated by ChannelsMetaclass from Annotated[ts[X], State(...)] markers.
    # alias -> _StateSpec(source_field, keyby, indexer)
    _declared_states: dict[str, _StateSpec] = {}

    # Populated by ChannelsMetaclass from Annotated[ts[X], Stage()] markers.
    _declared_stages: list[str] = []
    _declared_stage_options: dict[str, Stage] = {}

    # Populated by ChannelsMetaclass: the channels recorded in snapshots because they are marked Snapshot().
    _marked_snapshots: frozenset[str] = frozenset()

    # Populated by ChannelsMetaclass from Annotated[ts[X], Identity(...)] markers.
    _declared_identities: dict[str, Identity] = {}

    model_config = {"arbitrary_types_allowed": True}  # (for FeedbackOutputDef)

    _finalized: bool = PrivateAttr(default=False)

    # we use a Dict with None as the value instead of a set for each channel
    # to preserve insertion order
    _dynamic_keys: defaultdict[str, dict[Any, _NONE_TYPE]] = PrivateAttr(default_factory=lambda: defaultdict(dict))
    _delayed_channels: dict[str, DelayedEdge] = PrivateAttr(default_factory=dict)
    _delayed_edge_providers: dict[str, list[tuple[Any, Edge]]] = PrivateAttr(default_factory=lambda: defaultdict(list))
    _block_set_channels_until: datetime | None = PrivateAttr(default=None)
    _override_blocks: dict[Any, datetime | None] = PrivateAttr(default_factory=dict)
    _feedbacks: dict[int, FeedbackOutputDef] = PrivateAttr(default_factory=dict)

    # alias -> _StateSpec (annotation-declared and set_state-registered combined)
    _states: dict[str, _StateSpec] = PrivateAttr(default_factory=dict)
    # (alias, indexer) -> ConcurrentFutureAdapter trigger
    _state_requests: dict[tuple[str, str | int | None], Any] = PrivateAttr(default_factory=dict)
    # (alias, indexer) -> bound state Edge
    _state_edges: dict[tuple[str, str | int | None], Any] = PrivateAttr(default_factory=dict)
    # (alias, indexer) -> DelayedEdge handed out by get_state for a state that has
    # been declared (via Module.dynamic_state_channels) but not yet wired by set_state.
    # The DelayedEdge is bound to the real state Edge once set_state runs, so modules
    # may call get_state before the owning module's connect() runs.
    _delayed_state_edges: dict[tuple[str, str | int | None], DelayedEdge] = PrivateAttr(default_factory=dict)
    # alias -> element type for pre-declared but not-yet-wired dynamic states.
    _pending_state_element_types: dict[str, type] = PrivateAttr(default_factory=dict)
    _last_requests: dict[tuple[str, str | int | None], Any] = PrivateAttr(default_factory=dict)
    _next_requests: dict[tuple[str, str | int | None], Any] = PrivateAttr(default_factory=dict)
    _send_channels: dict[tuple[str, str | int | None], Any] = PrivateAttr(default_factory=dict)

    # Staging: channel_name -> _StageManager instance
    _stages: dict[str, _StageManager] = PrivateAttr(default_factory=dict)
    # Staging: channel_name -> GenericPushAdapter (release trigger)
    _stage_triggers: dict[str, Any] = PrivateAttr(default_factory=dict)
    # Staging: channel_name -> GenericPushAdapter (StagingEvent delta stream)
    _stage_events: dict[str, Any] = PrivateAttr(default_factory=dict)
    # Staging: ts[List[T]] channels, which release each staging as a single list tick
    _stage_batched: set[str] = PrivateAttr(default_factory=set)

    # inside context, the module being attached
    _module_being_attached: Any = PrivateAttr(None)
    # inside context, the requirements of the module being attached
    _module_being_attached_required: set[str] | None = PrivateAttr(None)

    # all modules that are required by other modules
    _modules_require: list[tuple[Any, str]] = PrivateAttr(default_factory=list)

    # all modules that are used, but not required, by other modules
    _modules_optional: list[tuple[Any, str]] = PrivateAttr(default_factory=list)

    # graph of channel connections
    # maps channel name to {set: [providers], get: [consumers]}
    _modules_connections_graph: dict[str, dict[str, list[Any]]] = PrivateAttr(default_factory=dict)

    _feedback_count: int = PrivateAttr(default=0)

    # Track unused channels
    # NOTE: this is private for now, only used by perspective module.
    # Might be public in the future.
    _null_ts: list[tuple[str, str | None]] = PrivateAttr(default_factory=list)

    def model_post_init(self, context: Any, /) -> None:
        # Seed instance state registry with class-level declarations from annotations.
        for alias, spec in self.__class__._declared_states.items():
            self._states[alias] = spec

    @classmethod
    def state_aliases(cls) -> list[str]:
        """Return the list of state aliases declared on the class via annotations."""
        return list(cls._declared_states.keys())

    def all_state_aliases(self) -> list[str]:
        """Return all known state aliases (declared + dynamically registered)."""
        return list(self._states.keys())

    def dynamic_keys(self) -> dict[str, list[Any]] | None:
        """Define dynamic dictionary keys by field, driven by data from the channels."""

    @contextmanager
    def _connection_context(self, module: Any) -> Any:
        """
        Context manager to track channel usage by modules.

        This context manager is used to keep track of which modules use which channels.
        The channel requirements can be specified using the 'requires' attribute of the module.

        Attributes:
            module (Any): The module for which the channel usage is being tracked.

        Usage:
            - If `requires` is None, all channels are assumed required
            - Else it must be of type ChannelSelection or a List and ONLY the channels
                specified by `requires` are required.
        """
        requires = getattr(module, "requires", None)
        if requires is not None:
            if isinstance(requires, list):
                self._module_being_attached_required = set(requires)
            else:
                self._module_being_attached_required = set(requires.select_from(self))

        override_block = getattr(module, "block_set_channels_until", None)
        if override_block is not None:
            self._override_blocks[module] = override_block

        # set module context to the module being attached
        self._module_being_attached = module

        # defer to context
        yield self

        # unset module context now that done with module
        self._module_being_attached = None

        # reset requirements now that done with module
        self._module_being_attached_required = None

    def _handle_module_requirements(self, field: str) -> None:
        module = self._module_being_attached
        if self._module_being_attached_required is None or field in self._module_being_attached_required:
            self._modules_require.append((module, field))
        else:
            self._modules_optional.append((module, field))

    def _add_field_to_graph(
        self,
        field: str,
        module: Any,
        setting: bool = False,
        indexer: int | str | None = None,
    ):
        # TODO handle indexer
        # add to graph
        if field not in self._modules_connections_graph:
            self._modules_connections_graph[field] = {"getters": [], "setters": []}

        if isinstance(module, str):
            name = f"{module}{f'<{indexer}>' if _has_indexer(indexer) else ''}"
        else:
            name = f"{module.__class__.__name__}{f'<{indexer}>' if _has_indexer(indexer) else ''}"

        if setting:
            if name not in self._modules_connections_graph[field]["setters"]:
                self._modules_connections_graph[field]["setters"].append(name)
        else:
            if name not in self._modules_connections_graph[field]["getters"]:
                self._modules_connections_graph[field]["getters"].append(name)

    def _validate_field_name(self, field: str) -> bool:
        return field in self.fields()

    def keys_for_channel(self, field: str) -> dict[Any, _NONE_TYPE] | None:
        """Return the set of keys for the channel"""
        if not self._finalized:
            raise GatewayException("Must finalize graph first")
        return self._keys_for_channel(field)

    def _keys_for_channel(self, field: str) -> dict[Any, _NONE_TYPE] | None:
        tstype = self.get_outer_type(field)
        if is_dict_basket(tstype):
            # get type of key in basket
            basket_key_type = get_dict_basket_key_type(tstype)
            if issubclass(basket_key_type, (PyEnum, CspEnum)):
                return {e: None for e in basket_key_type}
            else:
                return self._dynamic_keys.get(field, {})
        return None

    def _finalize(self) -> None:
        all_required_channels = {x[1] for x in self._modules_require}
        all_optional_channels = {x[1] for x in self._modules_optional if x not in all_required_channels}
        who_requires: dict[str, Any] = {x: [] for x in all_required_channels}
        who_requires_id: dict[str, id] = {x: set() for x in all_required_channels}
        for module, requires in self._modules_require:
            # Avoid checking module equality here, because it may fail if modules contain numpy arrays, csp edges, etc,
            # or it may be non-performant; instead look at modules based on id.
            if id(module) not in who_requires_id[requires]:
                who_requires[requires].append(module)
                who_requires_id[requires].add(id(module))

        if not self._finalized:
            # Auto-wire state collections declared via annotations.
            self._wire_declared_states()
            # Auto-wire staging declared via annotations.
            self._wire_declared_stages()
            # Register the records of channels with an Identity for lookup.
            self._wire_declared_identities()

            # first ensure everything is provided
            for (
                field,
                list_of_edges_and_modules,
            ) in self._delayed_edge_providers.items():
                # extract type
                tstype = self.get_outer_type(field)

                if len(list_of_edges_and_modules) == 0:
                    # Skip to next
                    continue

                if is_dict_basket(tstype):
                    # assemble by key type
                    list_of_channels_per_key: dict[str, list[Edge]] = {k: [] for k in self._keys_for_channel(field)}

                    for module, key_to_edge_mapping in list_of_edges_and_modules:
                        # each thing in list_of_edges_and_modules has a key->edge mapping
                        for key, edge in key_to_edge_mapping.items():
                            # collect on a per-key basis
                            list_of_channels_per_key[key].append((module, edge))

                    # now finally bind on a per-key basis
                    any_bound: bool = False
                    for (
                        key,
                        list_of_edges_and_modules,
                    ) in list_of_channels_per_key.items():
                        if list_of_edges_and_modules:
                            # providers, bind normally
                            self._bind_delayed_channel(field, list_of_edges_and_modules, indexer=key)
                            any_bound = True
                        else:
                            # no providers, bind to null ts
                            self._delayed_channels[field][key].bind(csp.null_ts(get_dict_basket_value_type(tstype)))
                            self._null_ts.append((field, str(key)))
                    if not any_bound:
                        # if nothing was bound, indicate as well
                        self._null_ts.append((field, None))

                elif is_list_basket(tstype):
                    # TODO
                    raise NotImplementedError()

                else:
                    self._bind_delayed_channel(field, list_of_edges_and_modules)

        # some bound checks
        # TODO make nicer
        for k, v in self._delayed_channels.items():
            if isinstance(v, dict):
                # Dict basket
                tstype = self.get_outer_type(k)
                value_type = get_dict_basket_value_type(tstype)
                optional_field = k in all_optional_channels
                any_bound = False
                for key, value in v.items():
                    if value.nodedef is _UnsetNodedef:
                        if optional_field:
                            # bind to null ts since optional
                            value.bind(csp.null_ts(value_type))
                            self._null_ts.append((k, str(key)))
                        else:
                            raise NoProviderException(f"Nothing provides required node: {k}-{key}")
                    else:
                        any_bound = True
                if not any_bound:
                    # if nothing was bound, indicate as well
                    self._null_ts.append((k, None))

            elif v.nodedef is _UnsetNodedef:
                if k in all_optional_channels:
                    # bind to null ts since optional
                    v.bind(csp.null_ts(v.tstype.typ))
                    self._null_ts.append((k, None))
                else:
                    raise NoProviderException(f"Nothing provides required node: {k}, required by {who_requires[k]}")

        for k, e_list in self._delayed_edge_providers.items():
            for _, v in e_list:
                if isinstance(v, dict):
                    for key, value in v.items():
                        if value.nodedef is _UnsetNodedef:
                            raise NoProviderException(f"Nothing provides required node: {k}-{key}")

                elif v.nodedef is _UnsetNodedef:
                    raise NoProviderException(f"Nothing provides required node: {k}, required by {who_requires[k]}")

        # rebuild graph for publishing
        for field in self._modules_connections_graph:
            self._modules_connections_graph[field]["getters"] = [module for module in self._modules_connections_graph[field]["getters"]]
            self._modules_connections_graph[field]["setters"] = [module for module in self._modules_connections_graph[field]["setters"]]
        self._finalized = True
        log.debug(f"Feedback count: {self._feedback_count}")

    def _wire_declared_states(self) -> None:
        for alias, spec in list(self._states.items()):
            if spec.source_field is None:
                continue  # registered via set_state, already wired
            if (alias, spec.indexer) in self._state_edges:
                continue

            # Skip if no module provides this channel (e.g. all setters disabled)
            if not self._delayed_edge_providers.get(spec.source_field):
                continue

            tstype = self.get_outer_type(spec.source_field)
            if is_dict_basket(tstype):
                if spec.indexer is None:
                    raise NotImplementedError(
                        f"Annotation-declared state '{alias}' on dict basket '{spec.source_field}' "
                        f"requires an indexer (set indexer=... in State(...))"
                    )
                edge = self.get_channel(spec.source_field, indexer=spec.indexer)
            else:
                edge = self.get_channel(spec.source_field)
            self._wire_state_edge(alias, edge, spec.keyby, spec.indexer)

    def _wire_declared_identities(self) -> None:
        """Register for lookup the records that tick on channels declared via Annotated[ts[X], Identity(...)].

        Not those of a type that registers its own records when they are made, as `GatewayStruct` does.
        """
        for field_name, identity in self.__class__._declared_identities.items():
            if not self._delayed_edge_providers.get(field_name) or self._identity_type(field_name) is None:
                continue
            edge = self.get_channel(field_name)
            for one in edge.values() if isinstance(edge, dict) else [edge]:
                _register_for_lookup(one, identity)

    def _identity_type(self, field: str) -> type | None:
        """The type of the records of a channel with an Identity, or None where they register themselves for lookup."""
        tstype = self.get_outer_type(field)
        element_type = get_dict_basket_value_type(tstype) if is_dict_basket(tstype) else tstype.typ if isTsType(tstype) else None
        if get_origin(element_type) is list:
            element_type = get_args(element_type)[0]
        if not isinstance(element_type, type) or issubclass(element_type, GatewayLookupMixin):
            return None
        return element_type

    @classmethod
    def identity_of(cls, field: str) -> Identity | None:
        """The Identity a channel declares for its records, if any."""
        return cls._declared_identities.get(field)

    def _wire_declared_stages(self) -> None:
        """Auto-wire staging for channels declared via Annotated[ts[X], Stage()]."""
        for field_name in self.__class__._declared_stages:
            if field_name in self._stages:
                continue  # already enabled via set_stage in connect

            if not self._delayed_edge_providers.get(field_name):
                continue  # no provider for this channel

            # Determine element type from the channel's ts type
            tstype = self.get_outer_type(field_name)
            if is_dict_basket(tstype):
                element_type = get_dict_basket_value_type(tstype)
            elif isTsType(tstype):
                element_type = tstype.typ
            else:
                continue

            # Unwrap List[T] -> T
            from typing import get_args as _get_args, get_origin as _get_origin

            batched = _get_origin(element_type) is list
            if batched:
                element_type = _get_args(element_type)[0]
                self._stage_batched.add(field_name)

            stage, push_adapter, event_adapter = build_staging_node(element_type, field_name, batched=batched)
            options = self.__class__._declared_stage_options.get(field_name)
            if options is not None:
                stage.owner_key, stage.admin, stage.area_per_item = options.owner, options.admin, options.area_per_item
            if (identity := self.identity_of(field_name)) is not None:
                stage.id_field, stage.keyed = identity.id, True
            self._stages[field_name] = stage
            self._stage_triggers[field_name] = push_adapter
            self._stage_events[field_name] = event_adapter

            # Wire the push adapter's output as an additional provider for this channel
            self._delayed_edge_providers[field_name].append((None, push_adapter.out()))

    def _bind_delayed_channel(self, field, list_of_edges_and_modules, indexer=None):
        tstype = self.get_outer_type(field)
        # Make sure a getter node exists first
        if field not in self._delayed_channels:
            self.get_channel(field)

        if is_dict_basket(tstype):
            # getter edge, should be a DelayedEdge
            getter_edge = self._delayed_channels[field][indexer]
        elif is_list_basket(tstype):
            # TODO
            raise NotImplementedError()
        else:
            # getter edge, should be a DelayedEdge
            getter_edge = self._delayed_channels[field]

        channels_with_blocks = []
        for module, raw_setter_edge in list_of_edges_and_modules:
            # Here, we perform a graph traversal to determine if this specific
            # setter edge forms a cycle if it reaches the getter edge. If it does,
            # we inject a feedback. This is done to break the cycle.
            setter_edge = self._add_feedback_if_setter_reaches_getter(raw_setter_edge, getter_edge)
            start_time = self._override_blocks.get(module)
            if start_time is not None:
                filter = csp.times(setter_edge) >= csp.const(start_time)
                edge = csp.filter(filter, setter_edge)
            elif self._block_set_channels_until is not None:
                filter = csp.times(setter_edge) >= csp.const(self._block_set_channels_until)
                edge = csp.filter(filter, setter_edge)
            else:
                edge = setter_edge
            channels_with_blocks.append(edge)

        getter_edge.bind(csp.flatten(channels_with_blocks))

    def _add_feedback_if_setter_reaches_getter(self, setter_edge: Edge, getter_edge: DelayedEdge) -> Edge:
        """We have a setter of an edge (channel or a key in a dict basket channel),
        and the corresponding getter_edge. We perform a graph traversal to determine
        if one of the ancestors of the setter edge requests the same edge we set.

        If so, then we have a cycle and need to introduce a feedback to break it.
        We must introduce a feedback somewhere along the path.
        To minimize affecting other parts of the graph, we introduce the feedback on the
        setter edge itself, namely, the feedback is bound to the setter edge, and the getter edge is bound to its output. Notably, since we could've introduced the feedback anywhere,
        there can be other possible solutions. This results in module ordering affecting
        where exactly we introduce feedbacks.
        """
        seen_edges = set()
        # BFS
        to_visit = deque([setter_edge])
        while to_visit:
            visiting_edge = to_visit.popleft()
            # We check that these are exactly the same object, since we care about the actual DelayedEdge
            # that is being passed around. This means that one of the ancestor nodes of our setter edge
            # requests the same channel we set. This is a cycle! Introduce a feedback to break it.
            if visiting_edge is getter_edge:
                # We have a cycle, delay!
                return self._replace_with_feedback(setter_edge)

            visiting_edge_id = id(visiting_edge)
            if visiting_edge_id in seen_edges:
                continue
            seen_edges.add(visiting_edge_id)
            visiting_node = visiting_edge.nodedef
            if not isinstance(visiting_node, FeedbackInputDef):
                # We recursively visit the inputs of the node to search for cycles.
                node_inputs = getattr(visiting_node, "_inputs", [])
                for edge_or_basket in node_inputs:
                    if isinstance(edge_or_basket, dict):
                        to_visit.extend(edge for edge in edge_or_basket.values() if id(edge) not in seen_edges)
                    elif isinstance(edge_or_basket, list):
                        to_visit.extend(edge for edge in edge_or_basket if id(edge) not in seen_edges)
                    elif id(edge_or_basket) not in seen_edges:
                        to_visit.append(edge_or_basket)
        return setter_edge

    def _replace_with_feedback(self, edge: Edge) -> Edge:
        feedback = self._feedbacks.get(id(edge))
        if feedback:
            # already exists as a feedback, get it
            return feedback.out()
        feedback = csp.feedback(edge.tstype.typ)
        self._feedback_count += 1

        # handle immediate or generic types
        if hasattr(edge.tstype.typ, "__name__"):
            # For types
            name = edge.tstype.typ.__name__
        elif hasattr(edge.tstype.typ, "_name"):
            # For generics
            name = "{}[{}]".format(
                edge.tstype.typ._name,
                ",".join(_.__name__ for _ in edge.tstype.typ.__args__),
            )
        else:
            # Give up easily
            name = None

        if name:
            # get name from arguments
            feedback.__name__ = f"Feedback<{name}>"
            feedback.out().nodedef.__name__ = f"Feedback<{name}>"

        # Bind and store feedback
        feedback.bind(edge)
        self._feedbacks[id(edge)] = feedback
        return feedback.out()

    def get_channel(
        self,
        field: str,
        indexer: int | str | None = None,
    ) -> Edge | dict[Any, Edge] | list[Edge]:
        # register as required
        self._handle_module_requirements(field)

        # add to graph
        self._add_field_to_graph(field, self._module_being_attached, False, indexer)

        # now try to get edge
        dep = getattr(self, field)

        # extract type
        tstype = self.get_outer_type(field)

        if dep is None:
            # Replace with a delayed edge to be filled in later

            # if dict basket, create for all keys
            if is_dict_basket(tstype):
                # get tstype of value in basket
                basket_value_type = get_dict_basket_value_tstype(tstype)

                # initialize to empty dict, map all keys to delayed channels
                self._delayed_channels[field] = {key: DelayedEdge(basket_value_type) for key in self._keys_for_channel(field)}

                for key, edge in self._delayed_channels[field].items():
                    # stash the name for later if we replace with a feedback
                    edge.__name__ = "{}{}".format(field, f"[{key.name}]" if hasattr(key, "name") else "")

            elif is_list_basket(tstype):
                # TODO
                raise NotImplementedError()
            else:
                # create delayed edge
                self._delayed_channels[field] = DelayedEdge(tstype)

                # stash the name for later if we replace with a feedback
                self._delayed_channels[field].__name__ = field

            # now set field to the delayed edge
            setattr(self, field, self._delayed_channels[field])

        if is_dict_basket(tstype) and _has_indexer(indexer):
            # if using an indexer, return that edge (raise if not recognized)
            if indexer not in self._keys_for_channel(field):
                raise GatewayException(
                    f"Unrecognized key for channel {field}: {indexer}. Keys must be Enum type or registered by a node using `dynamic_keys`"
                )
            return getattr(self, field)[indexer]

        elif is_list_basket(tstype):
            # TODO
            raise NotImplementedError()

        return getattr(self, field)

    @classmethod
    def get_outer_type(cls, field):
        return cls.model_fields[field].annotation

    def set_channel(
        self,
        field: str,
        edge: Edge | dict[Any, Edge] | list[Edge],
        indexer: int | str | None = None,
    ) -> None:
        # add to graph
        self._add_field_to_graph(field, self._module_being_attached, True, indexer)

        tstype = self.get_outer_type(field)
        if is_dict_basket(tstype):
            _is_dict_basket = True
        elif is_list_basket(tstype):
            # TODO
            raise NotImplementedError()
        else:
            _is_dict_basket = False

        # get the registered ts type
        if _is_dict_basket:
            gateway_tstype = get_dict_basket_value_tstype(tstype)
        else:
            gateway_tstype = tstype

        # validate arguments
        if _is_dict_basket and isinstance(edge, Edge) and not _has_indexer(indexer):
            # if its a dict basket and you set an edge, you need to provide an indexer
            raise GatewayException(f"Field `{field}` refers to a dict basket, and you have provided an edge {edge} but not an indexer")

        if _is_dict_basket and isinstance(edge, dict) and _has_indexer(indexer):
            # if its a dict basket and you set a dict, you should not provide an indexer
            raise GatewayException(f"Field `{field}` refers to a dict basket, and you have provided an edge basket but also an indexer {indexer}")

        if _is_dict_basket and isinstance(edge, dict) and not all(isinstance(edge_value, Edge) for edge_value in edge.values()):
            # must be flat dict->edge
            raise GatewayException(f"Edge basket for field `{field}` contains non edge fields `{edge}`")

        if not _is_dict_basket and not isinstance(edge, Edge):
            # must provide an edge type
            raise TypeError(f"Edge provided for field `{field}` is not an `Edge` instance {edge}")

        if not _is_dict_basket and _has_indexer(indexer):
            # don't provide an indexer for non-dict basket
            raise GatewayException(f"Indexer provided for field `{field}` but it is not a basket instance")

        # validate that its the right type
        edge_tstypes: list[TsType] = []
        if isinstance(edge, dict):
            # Dict Basket
            edge_tstypes = [v.tstype for v in edge.values()]
        else:
            edge_tstypes = [edge.tstype]  # type: ignore[union-attr]

        if not all(edge_tstype == gateway_tstype for edge_tstype in edge_tstypes):
            raise TypeError(f"Edge type incorrect for {field}: should be {gateway_tstype}, found {edge_tstypes[0]}")

        module = self._module_being_attached
        # Add edge to list of edge providers if its not already there
        if _is_dict_basket:
            if isinstance(edge, dict):
                # Dict Basket
                self._delayed_edge_providers[field].append((module, edge.copy()))
            else:
                # NOTE: all bad cases should be handled with exceptions above
                self._delayed_edge_providers[field].append((module, {indexer: edge}))
        else:
            self._delayed_edge_providers[field].append((module, edge))

        # TODO setup for all fields?
        self._set_last(field)
        self._set_next(field)

    def set_state(
        self,
        field_or_edge: Edge | str,
        keyby: str | tuple[str, ...],
        indexer: str | int | None = None,
    ) -> None:
        """Register a state collection on a channel.

        The first argument may be either:

        - a channel field name (``str``) — the edge is resolved via
          :meth:`get_channel`, and the state is exposed under that field name;
        - a csp ``Edge`` previously registered via :meth:`set_channel` — the
          field name is recovered by reverse lookup of the registered edge.

        ``keyby`` and ``indexer`` describe how ticks are accumulated. If the
        state is already registered, this is a no-op when ``keyby``/``indexer``
        match; otherwise a ``ValueError`` is raised.
        """
        if isinstance(field_or_edge, str):
            field = field_or_edge
            edge = self.get_channel(field, indexer=indexer) if indexer is not None else self.get_channel(field)
        elif isinstance(field_or_edge, Edge):
            edge = field_or_edge
            field = self._find_field_for_edge(edge)
            if field is None:
                raise ValueError(
                    "set_state could not resolve a channel name from the given edge; "
                    "register it via set_channel first, or pass the channel field name (str)."
                )
        else:
            raise TypeError(f"set_state expects a channel field name (str) or a csp Edge as the first argument; got {type(field_or_edge)}")

        keyby = _normalize_keyby(keyby)
        existing = self._states.get(field)
        if existing is not None:
            if existing.keyby != keyby or existing.indexer != indexer:
                raise ValueError(
                    f"State '{field}' already registered with "
                    f"keyby={existing.keyby!r}, indexer={existing.indexer!r}; "
                    f"cannot redefine with keyby={keyby!r}, indexer={indexer!r}"
                )
            if (field, indexer) in self._state_edges:
                return  # already wired

        # If this was pre-declared via dynamic_state_channels, it is no longer pending
        # once set_state is called for it.
        self._pending_state_element_types.pop(field, None)

        self._states[field] = _StateSpec(source_field=field, keyby=keyby, indexer=indexer)
        self._wire_state_edge(field, edge, keyby, indexer)

    def _find_field_for_edge(self, edge: Edge) -> str | None:
        """Reverse-lookup a channel field name for a previously-set edge."""
        for field, providers in self._delayed_edge_providers.items():
            for _module, provided in providers:
                if provided is edge:
                    return field
                if isinstance(provided, dict):
                    for v in provided.values():
                        if v is edge:
                            return field
        return None

    def _wire_state_edge(
        self,
        field: str,
        edge: Edge,
        keyby: str | tuple[str, ...],
        indexer: str | int | None,
    ) -> None:
        if get_origin(edge.tstype.typ) is list:
            edge_type_name = get_args(edge.tstype.typ)[0].__name__
            state_edge = build_track_state_node(csp.unroll(edge), keyby)
        else:
            edge_type_name = edge.tstype.typ.__name__
            state_edge = build_track_state_node(edge, keyby)

        state_edge.nodedef.__name__ = f"State[{edge_type_name}]"

        trigger = ConcurrentFutureAdapter(name=f"RequestState<{edge_type_name}>")
        named_on_request_node(f"QueryState<{edge_type_name}>")(state_edge, trigger.out())

        self._state_requests[field, indexer] = trigger
        # If a DelayedEdge was previously handed out by get_state (because another module
        # called get_state before this module's set_state), bind it now so the consumer's
        # edge resolves to the real state node.
        delayed = self._delayed_state_edges.get((field, indexer))
        if delayed is not None:
            delayed.bind(state_edge)
            self._state_edges[field, indexer] = delayed
        else:
            self._state_edges[field, indexer] = state_edge

    def _declare_dynamic_state(self, field: str, element_type: type) -> None:
        """Pre-register a dynamically-created state channel so that :meth:`get_state`
        for ``field`` returns a :class:`DelayedEdge` before the owning module's
        ``connect`` calls :meth:`set_state`.

        ``element_type`` is the unwrapped element type of the state (i.e. ``T`` for a
        channel typed as either ``ts[T]`` or ``ts[List[T]]``). The eventual
        :meth:`set_state` call provides ``keyby``/``indexer`` and binds the real state
        edge into the previously-handed-out :class:`DelayedEdge`.
        """
        if field in self._states or field in self._pending_state_element_types:
            return
        self._pending_state_element_types[field] = element_type

    def get_state(self, field: str, indexer: str | int | None = None) -> Any:
        """Return the underlying state Edge for ``field`` (csp-graph use)."""
        if (field, indexer) in self._state_edges:
            return self._state_edges[field, indexer]
        if field in self._pending_state_element_types:
            # Pre-declared by Module.dynamic_state_channels but the owning module has
            # not yet called set_state. Hand out a DelayedEdge that will be bound once
            # set_state runs (order-independent across modules).
            delayed = self._delayed_state_edges.get((field, indexer))
            if delayed is None:
                element_type = self._pending_state_element_types[field]
                delayed = DelayedEdge(ts[_StateManager[element_type]])
                delayed.__name__ = f"s_{field}"
                self._delayed_state_edges[field, indexer] = delayed
            return delayed
        if field not in self._states:
            raise NoProviderException(f"Unknown state: {field}")
        spec = self._states[field]
        if spec.source_field is None:
            raise NoProviderException(f"State '{field}' (indexer={indexer}) has not been wired yet")
        # Lazily wire annotation-declared state on first access
        tstype = self.get_outer_type(spec.source_field)
        if is_dict_basket(tstype):
            if spec.indexer is None:
                raise NotImplementedError(
                    f"Annotation-declared state '{field}' on dict basket '{spec.source_field}' requires an indexer (set indexer=... in State(...))"
                )
            edge = self.get_channel(spec.source_field, indexer=spec.indexer)
        else:
            edge = self.get_channel(spec.source_field)
        self._wire_state_edge(field, edge, spec.keyby, spec.indexer)
        return self._state_edges[field, indexer]

    def _set_last(self, field: str, indexer: str | int | None = None) -> None:
        # Bail if already setup
        if (field, indexer) in self._last_requests:
            return

        # get type of edge
        tstype = self.get_outer_type(field)

        # First ensure edge is constructed
        if _has_indexer(indexer):
            edge = self.get_channel(field, indexer)
        else:
            edge = self.get_channel(field)

        if is_dict_basket(tstype):
            # get tstype of value in basket
            basket_value_type = get_dict_basket_value_tstype(tstype)
            if hasattr(basket_value_type.typ, "__name__"):
                edge_type_name = basket_value_type.typ.__name__
            else:
                edge_type_name = str(basket_value_type.typ)
        else:
            if hasattr(tstype.typ, "__name__"):
                # instantiate tracker node
                edge_type_name = tstype.typ.__name__
            else:
                edge_type_name = str(tstype.typ)

        # setup ad-hoc querying
        trigger = ConcurrentFutureAdapter(name=f"RequestLast<{edge_type_name}>")

        if is_dict_basket(tstype):
            if _has_indexer(indexer):
                named_on_request_node_dict_basket(f"QueryLast<Basket<{edge_type_name}>>")({indexer: edge}, trigger.out())
            else:
                named_on_request_node_dict_basket(f"QueryLast<Basket<{edge_type_name}>>")(edge, trigger.out())
        else:
            named_on_request_node(f"QueryLast<{edge_type_name}>")(edge, trigger.out())

        # register the trigger
        self._last_requests[field, indexer] = trigger

    def _set_next(self, field: str, indexer: str | int | None = None) -> None:
        # Bail if already setup
        if (field, indexer) in self._next_requests:
            return

        # get type of edge
        tstype = self.get_outer_type(field)

        # First ensure edge is constructed
        if _has_indexer(indexer):
            edge = self.get_channel(field, indexer)
        else:
            edge = self.get_channel(field)

        if is_dict_basket(tstype):
            # get tstype of value in basket
            basket_value_type = get_dict_basket_value_tstype(tstype)
            if hasattr(basket_value_type.typ, "__name__"):
                edge_type_name = basket_value_type.typ.__name__
            else:
                edge_type_name = str(basket_value_type.typ)
        else:
            if hasattr(tstype.typ, "__name__"):
                # instantiate tracker node
                edge_type_name = tstype.typ.__name__
            else:
                edge_type_name = str(tstype.typ)

        # setup ad-hoc querying
        trigger = ConcurrentFutureAdapter(name=f"RequestLast<{edge_type_name}>")

        if is_dict_basket(tstype):
            if _has_indexer(indexer):
                named_wait_for_next_node_dict_basket(f"QueryNext<Basket<{edge_type_name}>>")({indexer: edge}, trigger.out())
            else:
                named_wait_for_next_node_dict_basket(f"QueryNext<Basket<{edge_type_name}>>")(edge, trigger.out())
        else:
            named_wait_for_next_node(f"QueryNext<{edge_type_name}>")(edge, trigger.out())

        # register the trigger
        self._next_requests[field, indexer] = trigger

    def send_channel_descriptors(self) -> list[_SendChannelDescriptor]:
        """Return channel, form model, basket status, and keys for gateway UI builders."""
        keys_by_channel: dict[str, list[str]] = {}
        for channel, indexer in self._send_channels:
            if indexer is not None and is_dict_basket(self.get_outer_type(channel)):
                keys_by_channel.setdefault(channel, []).append(getattr(indexer, "name", None) or str(indexer))

        descriptors = []
        seen: set[str] = set()
        for channel, _indexer in self._send_channels:
            if channel in seen:
                continue
            seen.add(channel)

            field_type = self.get_outer_type(channel)
            dict_basket = is_dict_basket(field_type)
            if dict_basket:
                model = get_dict_basket_value_type(field_type)
            elif isTsType(field_type):
                model = field_type.typ
            else:
                continue
            if get_origin(model) is list:
                model = get_args(model)[0]

            descriptors.append(
                _SendChannelDescriptor(
                    channel=channel,
                    model=model,
                    is_dict_basket=dict_basket,
                    keys=keys_by_channel.get(channel, []),
                )
            )
        return descriptors

    def add_send_channel(self, field: str, indexer: str | int | None = None) -> None:
        # TODO do we want this to happen automatically?
        # Do we want any edge to work with `send`, or only the ones
        # we explicitly opt-in to?

        # e.g. if i have a ManualOrderSubmitter, i can send
        # order requests. If i omit this, should i still be able
        # to send requests? What if i only want a readonly view?

        # ORIGINAL CODE

        # Put a send channel in for this field, later during
        # build time we will add the GenericPushAdapter to the
        # graph
        if not self._validate_field_name(field):
            raise AttributeError(f"{self.__class__} has no send channel attribute: {field}")

        # short circuit if already registered
        if (field, indexer) in self._send_channels:
            return

        # get type of edge
        tstype = self.get_outer_type(field)

        if is_dict_basket(tstype):
            if _has_indexer(indexer):
                # wire in now
                tstype = get_dict_basket_value_type(tstype)
                self._send_channels[field, indexer] = GenericPushAdapter(tstype, name=f"manual_{field}[{indexer}]")
            else:
                # Put it into the _send_channels for later processing
                # as we might not know all the keys yet
                self._send_channels[field, indexer] = (field,)
        else:
            if indexer is not None:
                raise TypeError(f"{field} provided with indexer but is not dict basket")
            tstype = tstype.typ
            self._send_channels[field, indexer] = GenericPushAdapter(tstype, name=f"manual_{field}")

    def _add_send_channel_dict_basket(self, field: str, keys: list[str] | type[PyEnum] | type[CspEnum]) -> None:
        # NOTE: Do not call this directly, it is used in the factory finalization

        # get type of edge
        tstype = self.get_outer_type(field)

        # ensure its a dict basket, if this fails something
        # is dramatically wrong
        assert is_dict_basket(tstype)

        # extract inner type
        key_type = get_dict_basket_key_type(tstype)
        value_tstype = get_dict_basket_value_tstype(tstype)

        # replace with actual generic push adapter that will convert
        # GPA[dict] -> dict to keys + data -> send to dict basket channels
        gpa = GenericPushAdapter(object, name=f"manual_{field}")

        @csp.node
        def _dict_basket_synchronizer(data: ts[object]) -> csp.OutputBasket(dict[key_type, value_tstype], shape=list(keys)):
            if csp.ticked(data):
                csp.output(data)

        self._send_channels[field, None] = (gpa, _dict_basket_synchronizer(gpa.out()))

    def last(self, field: str, indexer: str | int | None = None, *, timeout=None) -> None:
        self._check(field, self._last_requests, "last")

        # FIXME decide if we want to keep indexer
        # last_edge = self._last_requests[field, indexer]
        last_edge = self._last_requests[field, None]

        # trigger request for last into graph
        future = last_edge.push_tick()

        # wait for result
        result = future.result(timeout=timeout)
        if _has_indexer(indexer):
            return result.get(indexer)
        return result

    async def last_async(self, field: str, indexer: str | int | None = None, *, timeout=None) -> Any:
        """Return the last channel value asynchronously."""
        self._check(field, self._last_requests, "last")
        future = self._last_requests[field, None].push_tick()
        result = await asyncio.wait_for(asyncio.shield(asyncio.wrap_future(future)), timeout=timeout)
        if _has_indexer(indexer):
            return result.get(indexer)
        return result

    def next(self, field: str, indexer: str | int | None = None, *, timeout=None) -> None:
        self._check(field, self._last_requests, "last")

        # FIXME decide if we want to keep indexer
        # next_edge = self._next_requests[field, indexer]
        next_edge = self._next_requests[field, None]

        # trigger request for next into graph
        future = next_edge.push_tick()

        # wait for result
        result = future.result(timeout=timeout)
        if _has_indexer(indexer):
            return result.get(indexer)
        return result

    async def next_async(self, field: str, indexer: str | int | None = None, *, timeout=None) -> Any:
        """Return the next channel value asynchronously, without holding a thread while waiting."""
        self._check(field, self._last_requests, "last")
        future = self._next_requests[field, None].push_tick()
        result = await asyncio.wait_for(asyncio.shield(asyncio.wrap_future(future)), timeout=timeout)
        if _has_indexer(indexer):
            return result.get(indexer)
        return result

    def state(self, field: str, indexer: str | int | None = None, *, timeout=None) -> Any:
        self._check(field, self._state_requests, "state", indexer=indexer)

        # TODO make sure not called from inside graph context
        trigger = self._state_requests[field, indexer]

        # trigger request for state into graph
        future = trigger.push_tick()

        # wait for result
        return future.result(timeout=timeout)

    def query(self, field: str, indexer: str | int | None = None, query: "Query" = None) -> Any:
        state = self.state(field=field, indexer=indexer)

        if state:
            return state.query(query)
        return []

    def send(self, field: str, value: Any, indexer: str | int | None = None) -> None:
        # TODO elaborate
        if not self._validate_field_name(field):
            raise AttributeError(f"{self.__class__} has no send channel attribute: {field}")

        self._check(field, self._send_channels, "send channel", indexer=indexer)
        send_channel = self._send_channels[field, indexer]

        if isinstance(send_channel, GenericPushAdapter):
            send_channel.push_tick(value)
        else:
            # basket, push into first item of tuple
            send_channel[0].push_tick(value)

    # ------------------------------------------------------------------
    # Staging API
    # ------------------------------------------------------------------

    def set_stage(self, field: str, owner: str | None = None, admin: dict[str, Any] | None = None, area_per_item: bool = False) -> None:
        """Enable staging mode for a channel.

        Once staging is enabled, the channel gains stage_add/stage_remove/
        stage_release/stage_list/stage_lookup methods. On a ``ts[List[T]]`` channel each
        released staging ticks once with its items as the list; otherwise each released
        item ticks on its own. ``owner``, ``admin``, and ``area_per_item`` work as they do on ``Stage``.

        Must be called during module connect (before finalization).
        """
        if field in self._stages:
            return  # already enabled

        if not self._validate_field_name(field):
            raise AttributeError(f"{self.__class__} has no channel: {field}")

        # Determine element type from the channel's ts type
        tstype = self.get_outer_type(field)
        if is_dict_basket(tstype):
            element_type = get_dict_basket_value_type(tstype)
        elif isTsType(tstype):
            element_type = tstype.typ
        else:
            raise TypeError(f"Cannot enable staging on non-timeseries field: {field}")

        # Unwrap List[T] -> T
        from typing import get_args as _get_args, get_origin as _get_origin

        batched = _get_origin(element_type) is list
        if batched:
            element_type = _get_args(element_type)[0]
            self._stage_batched.add(field)

        stage, push_adapter, event_adapter = build_staging_node(element_type, field, batched=batched)
        stage.owner_key, stage.admin, stage.area_per_item = owner, admin or {}, area_per_item
        if (identity := self.identity_of(field)) is not None:
            stage.id_field, stage.keyed = identity.id, True
        self._stages[field] = stage
        self._stage_triggers[field] = push_adapter
        self._stage_events[field] = event_adapter

        # Wire the push adapter's output as an additional provider for this channel
        module = self._module_being_attached
        self._delayed_edge_providers[field].append((module, push_adapter.out()))

    def get_stage_events(self, field: str) -> Any:
        """The ``ts[StagingEvent]`` delta stream for a staged channel.

        Ticks once per affected record as stagings are created, added to, removed from and released, so a
        module can react to what is being staged -- for example to build a derived staging on another
        channel, and to release or remove it when the upstream staging is.
        """
        if field not in self._stage_events:
            raise NoProviderException(f"No staging enabled for channel: {field}")
        return self._stage_events[field].out()

    def add_stage_listener(self, field: str, listener: Any) -> None:
        """Call ``listener(events)`` whenever ``field``'s staging areas change.

        The callback counterpart of :meth:`get_stage_events`, for observers that are not part of the
        graph. Stages declared by annotation are wired during finalization, after every module's
        ``connect``, so a listener -- unlike a graph edge -- can be attached from a later hook.
        """
        if field not in self._stages:
            raise NoProviderException(f"No staging enabled for channel: {field}")
        self._stages[field].add_listener(listener)

    def set_stage_requests(self, field: str, requests: Any) -> None:
        """Drive a staged channel from a ``ts[StagingRequest]``.

        The graph-native counterpart to calling ``stage_add``/``stage_remove``/``stage_release``
        directly: each tick is applied to ``field``'s staging areas.
        """
        if field not in self._stages:
            raise NoProviderException(f"No staging enabled for channel: {field}")
        apply_stage_requests(requests, self, field)

    def stage_owner(self, field: str, identity: dict[str, Any] | None) -> Any:
        """The ``owner`` to pass to the staging methods for a caller with ``identity`` on ``field``.

        None, meaning all staging areas, unless the channel was staged with ``owner`` and the identity
        does not match its ``admin``. Raises PermissionError if the identity lacks the ``owner`` key.
        """
        if field not in self._stages:
            raise NoProviderException(f"No staging enabled for channel: {field}")
        return self._stages[field].owner_for(identity)

    def staged_channels(self) -> list[str]:
        """Return list of channel names that have staging enabled."""
        return list(self._stages.keys())

    def stage_add(
        self,
        field: str,
        struct: Any = None,
        staging_ids: list[str] | None = None,
        owner: Any = None,
        principal: str = "",
    ) -> list[str]:
        """Add a struct to staging area(s) for a channel.

        Items must have a non-null, hashable id; otherwise ValueError is raised before any change.
        ``principal`` is recorded as the struct's submitter.

        See docs/wiki/Staging.md for full semantics.
        """
        if field not in self._stages:
            raise NoProviderException(f"No staging enabled for channel: {field}")
        return self._stages[field].stage_add(struct, staging_ids, owner, principal)

    def stage_check(self, field: str, struct: Any) -> None:
        """Raise ``ValueError`` for a struct that cannot be staged on a channel, as it has no id."""
        if field not in self._stages:
            raise NoProviderException(f"No staging enabled for channel: {field}")
        self._stages[field]._validate_identity(struct)

    def stage_remove(
        self,
        field: str,
        struct: Any = None,
        staging_ids: list[str] | None = None,
        owner: Any = None,
        principal: str = "",
        check: Any = None,
    ) -> list[str]:
        """Remove struct(s) from staging area(s).

        Items must have a non-null, hashable id; otherwise ValueError is raised before any change.
        ``check``, if given, is called with a list of ``(item, submitter)`` pairs for the items removed,
        and if it raises, nothing is removed.

        See docs/wiki/Staging.md for full semantics.
        """
        if field not in self._stages:
            raise NoProviderException(f"No staging enabled for channel: {field}")
        return self._stages[field].stage_remove(struct, staging_ids, owner, principal, check)

    def stage_release(
        self,
        field: str,
        staging_ids: list[str] | None = None,
        owner: Any = None,
        principal: str = "",
        check: Any = None,
    ) -> dict[str, list[Any]]:
        """Release staged structs into the channel.

        On a ``ts[List[T]]`` channel each staging is pushed as one list tick; otherwise
        items are pushed individually. ``principal`` is recorded as the approver, and ``check`` works
        as it does for ``stage_reject``.
        Returns dict mapping staging_id -> list of released structs.
        """
        if field not in self._stages:
            raise NoProviderException(f"No staging enabled for channel: {field}")

        stage = self._stages[field]
        released = stage.stage_release(staging_ids, owner, principal, check)

        push_adapter = self._stage_triggers[field]
        for items in released.values():
            if field in self._stage_batched:
                if items:
                    push_adapter.push_tick(list(items))
            else:
                for item in items:
                    push_adapter.push_tick(item)

        return released

    def stage_reject(
        self,
        field: str,
        staging_ids: list[str] | None = None,
        owner: Any = None,
        principal: str = "",
        check: Any = None,
    ) -> dict[str, list[Any]]:
        """Drop staging areas without releasing them. No ids rejects every staging area.

        ``principal`` is recorded as the approver. ``check``, if given, is called with a list of
        ``(item, submitter)`` for the items to be rejected before anything changes, and raises to stop.
        Returns dict mapping staging_id -> list of rejected structs.
        """
        if field not in self._stages:
            raise NoProviderException(f"No staging enabled for channel: {field}")
        return self._stages[field].stage_reject(staging_ids, owner, principal, check)

    def stage_list(
        self,
        field: str,
        staging_id: str | None = None,
        owner: Any = None,
    ) -> list[str]:
        """List staging IDs for a channel.

        See docs/wiki/Staging.md for full semantics.
        """
        if field not in self._stages:
            raise NoProviderException(f"No staging enabled for channel: {field}")
        return self._stages[field].stage_list(staging_id, owner)

    def stage_lookup(
        self,
        field: str,
        staging_id: str | None = None,
        owner: Any = None,
    ) -> dict[str, list[Any]]:
        """Look up contents of staging area(s).

        Returns dict mapping staging_id -> list of structs.
        """
        if field not in self._stages:
            raise NoProviderException(f"No staging enabled for channel: {field}")
        return self._stages[field].stage_lookup(staging_id, owner)

    def _check(self, field: str, where: dict, kind: str, indexer: str | int | None = None) -> None:
        if (field, indexer) not in where:
            # TODO should only be called once the graph is started
            raise NoProviderException("Nobody provides {}: {}{}".format(kind, field, f"-{indexer}" if _has_indexer(indexer) else ""))

    def override(self, field: str, value: Any) -> None:
        raise NotImplementedError()

    @classmethod
    def markers(cls, field: str, kind: type | tuple[type, ...]) -> list:
        """The markers of type `kind` in a channel's ``Annotated`` metadata, in the order declared."""
        info = cls.model_fields.get(field)
        return [meta for meta in info.metadata if isinstance(meta, kind)] if info is not None else []

    @classmethod
    def fields(cls) -> list[str]:
        return list(cls.model_fields.keys())

    def graph(self):
        if not self._finalized:
            raise GatewayException("Must finalize graph first")
        return self._modules_connections_graph


ChannelsType = TypeVar("ChannelsType", bound=Channels)
