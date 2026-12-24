# Staging

Staging lets structs be accumulated into named **staging areas** and released into a channel as a
batch, rather than sent one at a time. A staging area is identified by a `staging_id` and holds a list
of structs that have been staged but not yet released.

Staging is available over REST, from Python, and from inside the csp graph.

## Enabling staging

Either declare it on the channel:

```python
from typing import Annotated
from csp_gateway.server.gateway.csp.stage import Stage

class MyChannels(GatewayChannels):
    orders: Annotated[ts[OrderStruct], Stage()] = None
```

or enable it in a module's `connect`:

```python
channels.set_stage("orders")
```

Both are equivalent, and enabling a channel twice is a no-op. `channels.staged_channels()` lists the
channels that have staging enabled.

### Restricting staging areas to their creator

By default, all callers share a channel's staging areas. Set `owner` to restrict each staging area to
the user who created it:

```python
orders: Annotated[ts[OrderStruct], Stage(owner="user", admin={"role": "admin"})] = None
```

`owner` is the identity key that identifies the user. A REST request then only sees and changes staging
areas created by the same user. Requests for the latest staging area, or for all of them, apply to that
user's areas only, and a request naming another user's area is handled as if the id did not exist.
Users whose identity matches every key in `admin` see and change all staging areas; each value in
`admin` is an accepted value or a list of accepted values. The staging panel lists only the current
user's staging areas.

The identity comes from the request, so this needs an authentication middleware and
`AuthFilterMiddleware`. A request with no identity, or with one missing the `owner` key, is rejected
with `403`.

`channels.set_stage("orders", owner="user")` sets the same options. Python code, and `StagingRequest`
ticks from the graph, pass no owner and see every staging area. To act for a user from Python, pass
`owner=channels.stage_owner("orders", identity)` to the staging methods.

### One area per record

With `Stage(area_per_item=True)` (or `channels.set_stage("orders", area_per_item=True)`), each record
added without staging ids goes into a new area of its own, so it can be released or rejected on its own,
for example when each staged message needs its own approval. Adding a record to an existing area, by id
or with `[]`, raises `ValueError`, which the REST API returns as `400`.

## Operations

`struct` and `staging_ids` combine to select what is affected. The distinction between `None` (unset)
and `[]` (empty list) is meaningful for `staging_ids`.

Each struct passed to `stage_add` or `stage_remove` must have a non-null, hashable `id`.
A missing, null, or unhashable `id` raises `ValueError` without changing staging contents or emitting events.

### `stage_add(field, struct=None, staging_ids=None)`

| `struct` | `staging_ids`  | Effect                                                                                                         |
| -------- | -------------- | -------------------------------------------------------------------------------------------------------------- |
| `None`   | `None` or `[]` | Open a new empty staging area                                                                                  |
| `None`   | `[ids]`        | `ValueError` — nothing to add                                                                                  |
| struct   | `None`         | Add to the most recent staging, or open one if none exist                                                      |
| struct   | `[]`           | Add to every staging that does not already hold it; open one if none exist, or if it is already in all of them |
| struct   | `[ids]`        | Add to each named staging; `KeyError` if an id is unknown                                                      |

Returns the list of staging ids affected.

### `stage_remove(field, struct=None, staging_ids=None)`

| `struct` | `staging_ids` | Effect                                           |
| -------- | ------------- | ------------------------------------------------ |
| `None`   | `None`        | Drop the most recent staging area entirely       |
| `None`   | `[]`          | Drop every staging area                          |
| `None`   | `[ids]`       | Empty the named staging areas, leaving them open |
| struct   | `None`        | Remove from the most recent staging holding it   |
| struct   | `[]`          | Remove from every staging holding it             |
| struct   | `[ids]`       | Remove from each named staging                   |

Note the asymmetry: with no `struct`, an unset `staging_ids` **drops** a staging area, while naming
ids only **empties** them.

A struct is matched by its `id`, so a partial struct carrying just the right `id` is enough to remove
a record.

Returns the list of staging ids affected.

### `stage_release(field, staging_ids=None)`

Releases the staged structs into the channel. On a `ts[List[T]]` channel each staging area ticks once,
with its structs as the list, so a staging released into a channel of waves arrives as one wave; on
any other channel each struct is ticked individually. Passing no ids releases every staging area.
Returns `{staging_id: [structs]}`.

A released staging area is **dropped**, not archived: its contents have been delivered on the channel
and on the release event, so it no longer appears in `stage_list` or `stage_lookup`.

### `stage_reject(field, staging_ids=None)`

Drops staging areas without releasing them. It selects areas as `stage_release` does, and reports a
`REJECTED` event for each area with the records it held. Returns `{staging_id: [structs]}`.

### `stage_list(field, staging_id=None)` and `stage_lookup(field, staging_id=None)`

`stage_list` returns the pending staging ids, or `[staging_id]` if that one is pending and `[]` if it
is not. `stage_lookup` returns `{staging_id: [structs]}` for the pending areas.

### Submitters and approvers

`stage_add`, `stage_remove`, `stage_release`, and `stage_reject` take a `principal`: the id of the
principal making the change. `stage_add` records it as the submitter of each record it adds, and each
event the call causes includes it, so the `ADDED` events name who staged each record and the `RELEASED`
and `REJECTED` events name who released or rejected it. The REST routes pass the request's principal
when `MountPrincipalMiddleware` is mounted, and an empty id otherwise.

`stage_remove`, `stage_release`, and `stage_reject` also take a `check`, which is called with a list
of `(record, submitter)` pairs for the records the call removes, releases, or rejects. If it raises,
nothing changes and no events are reported. `submitter` is empty for a record staged without a principal. The REST
routes use it to ask the authorizer about each record; see
[Authorization](Modules#Authorization).

## REST API

Each staged channel is mounted under `/api/v1/stage/{channel}` by `MountRestRoutes`. The `id` query
parameter is a comma-separated list of staging ids; omitting it is the unset case above, and passing
it empty (`?id=`) is the empty-list case.

| Method                              | Operation                                                    |
| ----------------------------------- | ------------------------------------------------------------ |
| `POST`                              | `stage_add` — body is the struct, or empty to open a staging |
| `DELETE`                            | `stage_remove` — body is the struct, or empty to empty/drop  |
| `PATCH`                             | `stage_release`                                              |
| `POST` to `/stage/{channel}/reject` | `stage_reject`                                               |
| `GET`                               | `stage_list`                                                 |
| `PUT`                               | `stage_lookup`                                               |

On a `ts[List[T]]` channel the body of a `POST` or a `DELETE` is one struct or a list of them. A list
is staged whole or not at all: each struct is checked for an id, and for an id already in use, before
any is staged. An empty list returns `400`.

A struct is staged by its `id` field, whatever its type. A channel whose records keep their id in
another field says which with an [`Identity`](Overview#markers) marker, and its staging areas then
hold one item for each id: an item staged with the id of one already in an area takes its place.

A validator rejecting a staged struct surfaces as a `422`; see
[Develop](Develop#Custom-Struct-Validators).

An item with a missing, null, or unhashable `id` returns `400` without changing staging. A struct
whose `id` is already in lookup for another record returns `409`. A staged struct is registered for
lookup only once it is added; a `DELETE` body names the staged struct to remove by its `id`, and is
never registered.

## Observing staging from the graph

Every staging mutation is published as a `ts[StagingEvent]` delta stream, one tick per affected
record:

```python
events = channels.get_stage_events("orders")   # ts[StagingEvent]
```

| Field        | Meaning                                                                        |
| ------------ | ------------------------------------------------------------------------------ |
| `channel`    | The staged channel                                                             |
| `staging_id` | The staging area affected                                                      |
| `action`     | `CREATED`, `ADDED`, `REMOVED`, `RELEASED` or `REJECTED`                        |
| `items`      | The record involved, or every record in the area for `RELEASED` and `REJECTED` |
| `principal`  | The id of the principal whose request caused the event, or empty               |

`CREATED` carries no items, and a staging area that is dropped reports a `REMOVED` per record followed
by a `REMOVED` with no items for the area itself. A released or rejected area reports only its
`RELEASED` or `REJECTED` event, and is gone afterwards.

`StagingEvent` ticks include the `principal`. Listeners added with `channels.add_stage_listener`
receive `(action, staging_id, items)` tuples, without it.

This makes staging composable. A module can watch one channel's staging, build its own on another
channel, and follow the upstream release:

```python
@csp.node
def mirror(events: ts[StagingEvent], channels: object, field: str) -> None:
    if csp.ticked(events):
        if events.action == StagingAction.ADDED:
            for item in events.items:
                channels.stage_add(field, hedge_for(item))
        elif events.action == StagingAction.RELEASED:
            channels.stage_release(field)
```

## Driving staging from the graph

Staging can also be mutated from a timeseries, as the graph-native counterpart to calling
`stage_add`/`stage_remove`/`stage_release` directly:

```python
channels.set_stage_requests("orders", requests)   # ts[StagingRequest]
```

A `StagingRequest` carries an `action` (the same five), the `items` to stage or unstage, and
`staging_ids`. Leaving `staging_ids` unset means the unset case above; setting it to an empty list
means the empty-list case. A `REMOVED` request with no items empties rather than unstaging a record.
