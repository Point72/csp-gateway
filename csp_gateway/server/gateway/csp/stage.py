"""Core staging support for csp-gateway channels.

A channel with staging enabled accumulates structs into named "staging areas"
before they are released into the main channel. This allows batch preparation
and atomic release of groups of structs.

Staging mutations are also published as a ``ts[StagingEvent]`` delta stream, so modules can react to
what is being staged (see ``GatewayChannels.get_stage_events``).
"""

import threading
from collections.abc import Callable, Iterator, MutableMapping
from typing import Any

import csp
from csp import Enum, ts
from csp.impl.genericpushadapter import GenericPushAdapter

from csp_gateway.utils import GatewayStruct

__all__ = (
    "Stage",
    "Staging",
    "StagingAction",
    "StagingEvent",
    "StagingRequest",
    "apply_stage_requests",
    "build_staging_node",
)


class StagingAction(Enum):
    """What happened to a staging area, one action per affected record."""

    CREATED = 0
    ADDED = 1
    REMOVED = 2
    RELEASED = 3
    REJECTED = 4


class StagingEvent(GatewayStruct):
    """One staging mutation, as ticked on a channel's staging event stream.

    ``CREATED`` and a whole-staging ``REMOVED`` carry no items; ``ADDED``/``REMOVED`` carry the single
    record involved, and ``RELEASED``/``REJECTED`` carry everything the staging held.

    ``principal`` is the id of the principal whose request caused the event: the submitter for ``ADDED``,
    the approver for ``RELEASED`` and ``REJECTED``. It is empty for changes made without one, such as from
    Python or the graph. ``timestamp`` is when the event happened.

    ``items`` uses ``list`` (untyped) for the same reason ``Staging.items`` does.
    """

    channel: str = ""
    staging_id: str = ""
    action: StagingAction = StagingAction.CREATED
    items: list = []
    principal: str = ""


class StagingRequest(GatewayStruct):
    """A request to mutate a staging area, tickable by a module.

    The same actions the REST API exposes: ``CREATED`` opens an empty staging, ``ADDED``/``REMOVED``
    stage or unstage each of ``items``, ``RELEASED`` releases, and ``REJECTED`` drops staging areas without
    releasing them. A ``REMOVED`` with no ``items`` clears rather than unstaging a particular record.

    Leaving ``staging_ids`` unset means "no ids" (the API's ``None``: latest, or a new staging); setting
    it to an empty list means "all" -- the same distinction the REST layer draws.
    """

    action: StagingAction = StagingAction.ADDED
    staging_ids: list
    items: list = []


@csp.node
def apply_stage_requests(requests: ts[StagingRequest], channels: object, field: str) -> None:
    """Apply ticked staging requests to ``field``'s staging areas."""
    if csp.ticked(requests):
        # Unset means None (latest / new); an explicit empty list means all.
        staging_ids = requests.staging_ids if hasattr(requests, "staging_ids") else None
        if requests.action == StagingAction.RELEASED:
            channels.stage_release(field, staging_ids=staging_ids)
        elif requests.action == StagingAction.REJECTED:
            channels.stage_reject(field, staging_ids=staging_ids)
        elif requests.action == StagingAction.CREATED:
            channels.stage_add(field, None, staging_ids=staging_ids)
        elif requests.action == StagingAction.ADDED:
            for item in requests.items:
                channels.stage_add(field, item, staging_ids=staging_ids)
        elif requests.action == StagingAction.REMOVED:
            if requests.items:
                for item in requests.items:
                    channels.stage_remove(field, item, staging_ids=staging_ids)
            else:
                channels.stage_remove(field, None, staging_ids=staging_ids)


class Stage:
    """Annotation marker for declaring staging on a channel.

    Usage::

        class MyChannels(GatewayChannels):
            orders: Annotated[ts[OrderStruct], Stage()] = None

    This is equivalent to calling ``channels.set_stage("orders")`` in the
    module's ``connect`` method.

    ``owner`` is the identity key that identifies a user. When it is set, each staging area belongs to
    the user who created it, and a REST request only sees and changes that user's areas. Users whose
    identity matches every key in ``admin`` (an accepted value, or a list of them) see and change all
    of them. With ``area_per_item``, each record is staged in a new area of its own, so it is released
    or rejected on its own. See docs/wiki/Staging.md.
    """

    def __init__(self, owner: str | None = None, admin: dict[str, Any] | None = None, area_per_item: bool = False) -> None:
        self.owner = owner
        self.admin = admin or {}
        self.area_per_item = area_per_item


class Staging(GatewayStruct):
    """A staging group represented as a GatewayStruct.

    Each StagingArea gets a unique id and timestamp automatically from
    GatewayStruct. It holds a list of struct instances that have been staged
    but not yet released. The staging_id is simply ``self.id``.

    Note: ``items`` uses ``list`` (untyped) rather than ``List[GatewayStruct]``
    because CSP's C++ struct layer enforces strict type matching on typed lists,
    and not all channel structs inherit from GatewayStruct in the struct hierarchy.
    """

    items: list = []
    #: The ``owner`` key's value for the user who created this area, on a channel staged with ``owner``;
    #: None for an area created without one.
    owner: object = None
    #: The submitter principal id of each item, in the same order as ``items``; empty for an item
    #: staged without a principal
    submitters: list = []

    def add(self, struct, principal: str = "", id_field: str | None = None) -> None:
        """Add a struct. With `id_field`, it takes the place of an item that has its id, as the latest record of that id."""
        if id_field is not None:
            id = getattr(struct, id_field)
            for i, item in enumerate(self.items):
                if getattr(item, id_field) == id:
                    self.items[i] = struct
                    if i < len(self.submitters):
                        self.submitters[i] = principal
                    return
        self.items.append(struct)
        self.submitters.append(principal)

    def remove(self, struct, id_field: str = "id") -> bool:
        """Remove a struct by id, which is its `id_field` attribute. Returns True if found and removed."""
        id = getattr(struct, id_field, None)
        for i, item in enumerate(self.items):
            if getattr(item, id_field, None) == id:
                self.items.pop(i)
                if i < len(self.submitters):
                    self.submitters.pop(i)
                return True
        return False

    def clear(self) -> list:
        """Remove all items and return them."""
        items = self.items[:]
        self.items = []
        self.submitters = []
        return items

    def entries(self) -> list[tuple[Any, str]]:
        """Each item with its submitter."""
        return [(item, self.submitters[i] if i < len(self.submitters) else "") for i, item in enumerate(self.items)]

    def lookup(self) -> list:
        """Return a copy of the items list."""
        return self.items[:]


def _matches(actual: Any, expected: Any) -> bool:
    """Whether an identity value matches an accepted value, or shares one with a list of them."""
    actual = actual if isinstance(actual, (list, tuple, set)) else [actual]
    expected = expected if isinstance(expected, (list, tuple, set)) else [expected]
    return any(value in expected for value in actual if value is not None)


class _AreasOfOwner(MutableMapping):
    """The staging areas belonging to one owner, with changes made to the full set. With ``owner=None``
    it holds every area."""

    def __init__(self, areas: dict[str, Staging], owner: object) -> None:
        self._areas = areas
        self._owner = owner

    def _owns(self, area: Staging) -> bool:
        return self._owner is None or area.owner == self._owner

    def __getitem__(self, sid: str) -> Staging:
        area = self._areas[sid]
        if not self._owns(area):
            raise KeyError(sid)
        return area

    def __setitem__(self, sid: str, area: Staging) -> None:
        self._areas[sid] = area

    def __delitem__(self, sid: str) -> None:
        self[sid]
        del self._areas[sid]

    def __iter__(self) -> Iterator[str]:
        return iter([sid for sid, area in self._areas.items() if self._owns(area)])

    def __len__(self) -> int:
        return sum(1 for _ in self)

    def new(self) -> Staging:
        area = Staging(owner=self._owner)
        self._areas[area.id] = area
        return area


class _StageManager:
    """Manages multiple staging areas for a single channel.

    Thread-safe: all mutations are guarded by a lock. Mutations are reported to ``on_event`` as a list
    of ``(action, staging_id, items, principal)`` deltas, and to listeners as ``(action, staging_id,
    items)`` deltas, derived by diffing the areas around each operation so the branchy add/remove
    semantics only have to be expressed once.
    """

    def __init__(self, on_event: Callable[[list], None] | None = None):
        # Reentrant so the public wrappers can snapshot/diff around the locked implementations.
        self._lock = threading.RLock()
        self._areas: dict[str, Staging] = {}
        self._on_event = on_event
        self._listeners: list[Callable[[list], None]] = []
        #: The attribute of an item that is its id: from the channel's `Identity`, where it has one.
        self.id_field = "id"
        #: Whether the channel declares an `Identity`. Its ids are keys that records share, so an item
        #: added to an area takes the place of the one there with its id.
        self.keyed = False
        # From `Stage(owner=..., admin=...)`
        self.owner_key: str | None = None
        self.admin: dict[str, Any] = {}
        # From `Stage(area_per_item=...)`
        self.area_per_item = False

    def owner_for(self, identity: dict[str, Any] | None) -> object:
        """The owner for a caller with ``identity``: None, meaning all staging areas, if there is no
        ``owner_key`` or the identity matches ``admin``, otherwise the identity's ``owner_key`` value.
        Raises PermissionError if the identity has none."""
        if self.owner_key is None:
            return None
        if identity and self.admin and all(_matches(identity.get(key), expected) for key, expected in self.admin.items()):
            return None
        owner = identity.get(self.owner_key) if identity else None
        if owner is None:
            raise PermissionError(f"Staging on this channel requires an identity with {self.owner_key!r}")
        return owner

    def _areas_of(self, owner: object) -> _AreasOfOwner:
        return _AreasOfOwner(self._areas, owner)

    def add_listener(self, listener: Callable[[list], None]) -> None:
        """Also report deltas to ``listener``.

        Unlike ``on_event`` -- which feeds the graph's event adapter and so must be set while the graph is
        built -- listeners may be attached at any point, including after the graph is finalized.
        """
        self._listeners.append(listener)

    def _snapshot(self) -> dict[str, list]:
        """The current areas as ``staging_id -> items``. Call under the lock."""
        return {sid: area.items[:] for sid, area in self._areas.items()}

    def _diff(self, before: dict[str, list]) -> list:
        """Deltas between ``before`` and the current areas. Call under the lock.

        A staging that vanished is reported as a removal of each of its records followed by a removal of
        the staging itself. Releases do not go through here -- they are reported explicitly.
        """
        events = []
        after = self._snapshot()
        for sid, items in after.items():
            previous = before.get(sid)
            if previous is None:
                events.append((StagingAction.CREATED, sid, []))
                previous = []
            if self.keyed:
                # An area holds one item for each id, so one that took the place of another with its id is a removal and an addition.
                was = {getattr(item, self.id_field): item for item in previous}
                now = {getattr(item, self.id_field): item for item in items}
                events.extend((StagingAction.REMOVED, sid, [item]) for id, item in was.items() if now.get(id) is not item)
                events.extend((StagingAction.ADDED, sid, [item]) for id, item in now.items() if was.get(id) is not item)
                continue
            previous_ids = {item.id for item in previous}
            current_ids = {item.id for item in items}
            events.extend((StagingAction.ADDED, sid, [item]) for item in items if item.id not in previous_ids)
            events.extend((StagingAction.REMOVED, sid, [item]) for item in previous if item.id not in current_ids)
        for sid, items in before.items():
            if sid not in after:
                events.extend((StagingAction.REMOVED, sid, [item]) for item in items)
                events.append((StagingAction.REMOVED, sid, []))
        return events

    def _emit(self, events: list, principal: str = "") -> None:
        if not events:
            return
        if self._on_event is not None:
            self._on_event([(action, sid, items, principal) for action, sid, items in events])
        for listener in self._listeners:
            listener(events)

    @property
    def staging_ids(self) -> list[str]:
        with self._lock:
            return list(self._areas.keys())

    def _validate_identity(self, struct: object | None) -> None:
        if struct is None:
            return
        identity = getattr(struct, self.id_field, None)
        if identity is None:
            raise ValueError(f"Staged items must have a non-null {self.id_field}")
        try:
            hash(identity)
        except TypeError:
            raise ValueError("Staged item id must be hashable") from None

    def stage_add(
        self,
        struct: GatewayStruct | None = None,
        staging_ids: list[str] | None = None,
        owner: object = None,
        principal: str = "",
    ) -> list[str]:
        """Add a struct to staging area(s), reporting what changed.

        Items must have a non-null, hashable id. Invalid items raise ValueError without changing staging.
        ``principal`` is recorded as the struct's submitter.

        Returns the list of staging IDs affected.
        """
        with self._lock:
            self._validate_identity(struct)
            before = self._snapshot()
            affected = self._stage_add(struct, staging_ids, owner, principal)
            events = self._diff(before)
            self._emit(events, principal)
        return affected

    def stage_remove(
        self,
        struct: GatewayStruct | None = None,
        staging_ids: list[str] | None = None,
        owner: object = None,
        principal: str = "",
        check: Callable[[list[tuple[Any, str]]], None] | None = None,
    ) -> list[str]:
        """Remove struct(s) from staging area(s), reporting what changed.

        Items must have a non-null, hashable id. Invalid items raise ValueError without changing staging.
        ``check``, if given, is called with a list of ``(item, submitter)`` pairs for the items removed;
        if it raises, staging is put back as it was and nothing is reported.

        Returns the list of staging IDs affected.
        """
        with self._lock:
            self._validate_identity(struct)
            before = self._snapshot()
            if check is not None:
                areas = dict(self._areas)
                entries = {sid: area.entries() for sid, area in areas.items()}
            affected = self._stage_remove(struct, staging_ids, owner)
            if check is not None:
                try:
                    check(self._removed(entries))
                except BaseException:
                    self._areas.clear()
                    self._areas.update(areas)
                    for sid, area in areas.items():
                        area.items = [item for item, _ in entries[sid]]
                        area.submitters = [submitter for _, submitter in entries[sid]]
                    raise
            events = self._diff(before)
            self._emit(events, principal)
        return affected

    def _removed(self, entries: dict[str, list]) -> list[tuple[Any, str]]:
        """The ``(item, submitter)`` pairs in ``entries`` that are no longer staged. Call under the lock."""
        removed = []
        for sid, before in entries.items():
            area = self._areas.get(sid)
            remaining = area.items[:] if area is not None else []
            for item, submitter in before:
                index = next((i for i, other in enumerate(remaining) if other is item), None)
                if index is None:
                    removed.append((item, submitter))
                else:
                    remaining.pop(index)
        return removed

    def stage_release(
        self,
        staging_ids: list[str] | None = None,
        owner: object = None,
        principal: str = "",
        check: Callable[[list[tuple[Any, str]]], None] | None = None,
    ) -> dict[str, list[GatewayStruct]]:
        """Release staged structs, reporting one RELEASED event per staging.

        No ids releases every staging area. ``check``, if given, is called with a list of
        ``(item, submitter)`` pairs for the items to be released, before anything changes, and raises to
        stop the release. ``submitter`` is empty for an item staged without a principal.

        Returns a dict mapping staging_id -> list of released structs.
        """
        return self._take(StagingAction.RELEASED, staging_ids, owner, principal, check)

    def stage_reject(
        self,
        staging_ids: list[str] | None = None,
        owner: object = None,
        principal: str = "",
        check: Callable[[list[tuple[Any, str]]], None] | None = None,
    ) -> dict[str, list[GatewayStruct]]:
        """Drop staging areas without releasing them, reporting one REJECTED event per staging.

        Selects areas and calls ``check`` as ``stage_release`` does. Returns a dict mapping staging_id ->
        list of rejected structs.
        """
        return self._take(StagingAction.REJECTED, staging_ids, owner, principal, check)

    def _take(
        self,
        action: StagingAction,
        staging_ids: list[str] | None,
        owner: object,
        principal: str,
        check: Callable[[list[tuple[Any, str]]], None] | None,
    ) -> dict[str, list[GatewayStruct]]:
        """Drop the selected staging areas and return their contents. A dropped staging is gone; its
        contents are reported on the event (and, for a release, ticked on the channel)."""
        with self._lock:
            areas = self._areas_of(owner)
            selected = list(areas) if staging_ids is None else [sid for sid in dict.fromkeys(staging_ids) if sid in areas]
            if check is not None:
                check([entry for sid in selected for entry in areas[sid].entries()])
            taken = {}
            for sid in selected:
                taken[sid] = areas[sid].items[:]
                del areas[sid]
            self._emit([(action, sid, items) for sid, items in taken.items()], principal)
        return taken

    def _stage_add(
        self,
        struct: GatewayStruct | None = None,
        staging_ids: list[str] | None = None,
        owner: object = None,
        principal: str = "",
    ) -> list[str]:
        """Add a struct to staging area(s).

        Returns the list of staging IDs affected.
        See docs/wiki/Staging.md for the full semantics.
        """
        with self._lock:
            areas = self._areas_of(owner)
            if struct is None and staging_ids is not None and len(staging_ids) > 0:
                # None, [staging_id]: error
                raise ValueError("Cannot specify staging_ids without a struct to add")

            if struct is None:
                # None, None or None, []: create a new empty staging
                area = areas.new()
                return [area.id]

            if self.area_per_item:
                if staging_ids is not None:
                    raise ValueError("Each record staged on this channel gets its own area")
                area = areas.new()
                area.add(struct, principal, self.id_field if self.keyed else None)
                return [area.id]

            if staging_ids is None:
                # struct, None: if staging exists, add to latest; else create new
                if areas:
                    latest_id = list(areas.keys())[-1]
                    areas[latest_id].add(struct, principal, self.id_field if self.keyed else None)
                    return [latest_id]
                else:
                    area = areas.new()
                    area.add(struct, principal, self.id_field if self.keyed else None)
                    return [area.id]

            if len(staging_ids) == 0:
                # struct, []: add to all existing, or create new if none
                if areas and self.keyed:
                    # Each area holds one item for an id: it takes the place of the one there, or is added.
                    for area in areas.values():
                        area.add(struct, principal, self.id_field)
                    return list(areas.keys())
                if areas:
                    affected = []
                    for sid, area in areas.items():
                        # Add only if not already present
                        if not any(getattr(item, self.id_field) == getattr(struct, self.id_field) for item in area.items):
                            area.add(struct, principal, self.id_field if self.keyed else None)
                            affected.append(sid)
                    if not affected:
                        # Already in all, create a new one
                        area = areas.new()
                        area.add(struct, principal, self.id_field if self.keyed else None)
                        return [area.id]
                    return affected
                else:
                    area = areas.new()
                    area.add(struct, principal, self.id_field if self.keyed else None)
                    return [area.id]

            # struct, [staging_id, ...]: add to specified stagings
            for sid in staging_ids:
                if sid not in areas:
                    raise KeyError(f"Staging ID not found: {sid}")
            affected = []
            for sid in staging_ids:
                areas[sid].add(struct, principal, self.id_field if self.keyed else None)
                affected.append(sid)
            return affected

    def _stage_remove(
        self,
        struct: GatewayStruct | None = None,
        staging_ids: list[str] | None = None,
        owner: object = None,
    ) -> list[str]:
        """Remove struct(s) from staging area(s).

        Returns the list of staging IDs affected.
        See docs/wiki/Staging.md for the full semantics.
        """
        with self._lock:
            areas = self._areas_of(owner)
            if struct is None and staging_ids is not None and len(staging_ids) == 0:
                # None, []: clear all stagings
                affected = list(areas.keys())
                areas.clear()
                return affected

            if struct is None and staging_ids is None:
                # None, None: clear latest staging
                if not areas:
                    return []
                latest_id = list(areas.keys())[-1]
                del areas[latest_id]
                return [latest_id]

            if struct is None and staging_ids is not None and len(staging_ids) > 0:
                # None, [staging_id]: clear all structs from given staging
                affected = []
                for sid in staging_ids:
                    if sid in areas:
                        areas[sid].clear()
                        affected.append(sid)
                return affected

            if struct is not None and staging_ids is None:
                # struct, None: remove from latest staging containing it
                for sid in reversed(list(areas.keys())):
                    if areas[sid].remove(struct, self.id_field):
                        return [sid]
                return []

            if struct is not None and staging_ids is not None and len(staging_ids) == 0:
                # struct, []: remove from all stagings
                affected = []
                for sid, area in areas.items():
                    if area.remove(struct, self.id_field):
                        affected.append(sid)
                return affected

            # struct, [staging_id]: remove from specific staging
            affected = []
            for sid in staging_ids:
                if sid in areas and areas[sid].remove(struct, self.id_field):
                    affected.append(sid)
            return affected

    def stage_list(
        self,
        staging_id: str | None = None,
        owner: object = None,
    ) -> list[str]:
        """List staging IDs, or verify a specific one exists."""
        with self._lock:
            areas = self._areas_of(owner)
            if staging_id is None:
                return list(areas.keys())
            if staging_id in areas:
                return [staging_id]
            return []

    def stage_lookup(
        self,
        staging_id: str | None = None,
        owner: object = None,
    ) -> dict[str, list[GatewayStruct]]:
        """Look up contents of pending staging area(s).

        Returns dict mapping staging_id -> list of structs. Released stagings are gone; their contents
        were delivered on the channel and on the RELEASED event.
        """
        with self._lock:
            areas = self._areas_of(owner)
            if staging_id is None:
                return {sid: area.lookup() for sid, area in areas.items()}
            if staging_id in areas:
                return {staging_id: areas[staging_id].lookup()}
            return {}


def build_staging_node(element_type: type, channel: str = "", batched: bool = False) -> tuple:
    """Build a _StageManager and the push adapters that carry its output into the graph.

    Returns (stage, push_adapter, event_adapter) where:
    - stage: the _StageManager instance for managing staging areas
    - push_adapter: GenericPushAdapter to push released items into the graph, typed
      ``List[element_type]`` when ``batched`` (a ``ts[List[T]]`` channel) and ``element_type`` otherwise
    - event_adapter: GenericPushAdapter[StagingEvent] carrying the staging delta stream
    """
    event_adapter = GenericPushAdapter(StagingEvent, name=f"StagingEvents<{element_type.__name__}>")

    def _on_event(events: list) -> None:
        for action, staging_id, items, principal in events:
            event_adapter.push_tick(StagingEvent(channel=channel, staging_id=staging_id, action=action, items=items, principal=principal))

    stage = _StageManager(on_event=_on_event)
    release_type = list[element_type] if batched else element_type
    push_adapter = GenericPushAdapter(release_type, name=f"StagingRelease<{element_type.__name__}>")
    return stage, push_adapter, event_adapter
