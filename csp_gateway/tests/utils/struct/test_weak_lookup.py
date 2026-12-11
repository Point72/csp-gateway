import gc
import weakref
from concurrent.futures import ThreadPoolExecutor

import pytest

from csp_gateway import GatewayStruct
from csp_gateway.utils.struct import disable_weak_lookup, enable_weak_lookup, global_lookup


class Record(GatewayStruct):
    x: int = 0


class Other(GatewayStruct):
    x: int = 0


@pytest.fixture(autouse=True)
def weak():
    enable_weak_lookup()
    yield
    disable_weak_lookup()


@pytest.fixture
def strong():
    disable_weak_lookup()


def test_weak_registry_resolves_only_while_referenced():
    record, other = Record(x=1), Other(x=2)
    assert Record.lookup(record.id) is record
    assert global_lookup(record.id) is record
    assert global_lookup(record.id, Record) is record
    assert global_lookup(record.id, Other) is None
    assert Other.lookup(record.id) is None
    assert global_lookup(other.id, Other) is other

    reference, id = weakref.ref(record), record.id
    del record
    # Released as soon as the last reference goes, without waiting for a collection
    assert reference() is None
    assert Record.lookup(id) is None
    assert global_lookup(id) is None
    assert global_lookup(id, Record) is None
    assert Other.lookup(other.id) is other


def test_weak_registry_latest_instance_survives_release_of_earlier_one():
    # Releasing an instance leaves a later one registered under its ID, in the registry they share.
    first = Record(id="shared", x=1)
    other = Other(id="shared", x=2)
    del first
    assert Record.lookup("shared") is None
    assert global_lookup("shared") is other
    second = Record(id="shared", x=3)
    del other
    assert Other.lookup("shared") is None
    assert global_lookup("shared") is second
    assert Record.lookup("shared") is second


def test_switching_moves_registered_instances(strong):
    kept, dropped = Record(x=1), Record(x=2)
    dropped_ref, dropped_id = weakref.ref(dropped), dropped.id
    del dropped
    gc.collect()
    assert dropped_ref() is not None
    enable_weak_lookup()
    # The strong registry was the only holder; switching releases it.
    assert dropped_ref() is None
    assert global_lookup(dropped_id) is None
    assert Record.lookup(kept.id) is kept
    later = Record(x=3)
    disable_weak_lookup()
    assert Record.lookup(kept.id) is kept
    assert global_lookup(later.id) is later
    later_ref, later_id = weakref.ref(later), later.id
    del later
    gc.collect()
    assert later_ref() is not None
    assert Record.lookup(later_id) is later_ref()


def test_weak_registry_under_concurrent_construction():
    # Each thread keeps re-registering its own id, and also churns records under ids shared with
    # the other threads, so released entries are evicted while other threads register and look up.

    def work(index):
        mismatches = []
        current = None
        for n in range(2_000):
            current = Record(id=f"own-{index}", x=n)
            Record(id=f"shared-{n % 10}", x=n)
            if Record.lookup(f"own-{index}") is not current or global_lookup(f"own-{index}") is not current:
                mismatches.append(n)
        return mismatches

    with ThreadPoolExecutor(8) as pool:
        assert list(pool.map(work, range(8))) == [[]] * 8
    assert all(Record.lookup(f"shared-{n}") is None for n in range(10))


def test_switching_while_collections_evict_entries():
    # A collection can run while switching walks the registry, and drop the last reference to a registered record.
    held = [Record() for _ in range(200)]

    def drop_one(phase, info):
        if phase == "start" and held:
            held.pop()

    threshold = gc.get_threshold()
    gc.callbacks.append(drop_one)
    gc.set_threshold(1)
    try:
        disable_weak_lookup()
    finally:
        enable_weak_lookup()
        gc.set_threshold(*threshold)
        gc.callbacks.remove(drop_one)
