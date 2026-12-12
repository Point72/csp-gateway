//! Encoded rows keyed by row id, assembled into JSON arrays.
//!
//! A state keeps the JSON of each of its records here, keyed by the id it gives the record, so a query
//! can answer with a concatenation of bytes rather than by encoding objects again. Rows are filled
//! by readers, from the records their query selected, and dropped by the writer when the record for
//! an id is replaced.
//!
//! The race between the two is settled by generations. Every replacement gives the id a new
//! generation; a [`Snapshot`] remembers the generation it saw for each id, and its fills are only
//! kept by the store where that generation is still current. A reader that encoded an old record
//! therefore never leaves its bytes behind for a later query. A snapshot holds its own references to
//! the rows it serves, so the store's lock is only held for map operations, never while bytes are
//! copied out.

use std::collections::HashMap;
use std::fmt;
use std::hash::{BuildHasherDefault, Hasher};
use std::mem::MaybeUninit;
use std::ops::Range;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, RwLock, RwLockReadGuard, RwLockWriteGuard};

use memchr::memchr2;

/// The JSON of one record.
pub type Row = Arc<[u8]>;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Error {
    /// The row at this position of a snapshot was never filled.
    Missing(usize),
    /// A position past the end of a snapshot.
    OutOfRange(usize),
    /// Bytes that are not a JSON array, or not one of the expected length.
    NotArray {
        expected: usize,
        found: Option<usize>,
    },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Missing(position) => write!(f, "row {position} was not filled"),
            Error::OutOfRange(position) => write!(f, "row {position} is out of range"),
            Error::NotArray {
                expected,
                found: Some(found),
            } => write!(f, "expected a JSON array of {expected} rows, found {found}"),
            Error::NotArray { found: None, .. } => write!(f, "expected a JSON array"),
        }
    }
}

impl std::error::Error for Error {}

struct Slot {
    generation: u64,
    row: Option<Row>,
}

/// Hashes an id with a multiply and a shift: ids are trusted integers, so SipHash's flood resistance
/// buys nothing. The shift brings the well-mixed high bits down, so strided ids do not share buckets.
#[derive(Clone, Copy, Default)]
struct IdHasher(u64);

impl Hasher for IdHasher {
    fn finish(&self) -> u64 {
        self.0
    }

    fn write(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            self.0 = (self.0.rotate_left(8) ^ u64::from(byte)).wrapping_mul(0x9E37_79B9_7F4A_7C15);
        }
    }

    fn write_i64(&mut self, id: i64) {
        let mixed = (id as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15);
        self.0 = mixed ^ (mixed >> 32);
    }
}

type Slots = HashMap<i64, Slot, BuildHasherDefault<IdHasher>>;

#[derive(Default)]
struct Inner {
    slots: Slots,
    /// The last generation handed out. Generation 0 is an id the store has never seen.
    generation: u64,
    rows: usize,
    bytes: usize,
}

impl Inner {
    fn take(&mut self, row: Option<Row>) {
        if let Some(row) = row {
            self.rows -= 1;
            self.bytes -= row.len();
        }
    }

    fn keep(&mut self, row: &Row) {
        self.rows += 1;
        self.bytes += row.len();
    }
}

/// How much a store holds.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Stats {
    /// Ids with an encoded row.
    pub rows: usize,
    /// Bytes of those rows.
    pub bytes: usize,
    /// Ids the store tracks, with or without a row.
    pub ids: usize,
}

/// Rows [`RowStore::fill`] keeps per hold of the lock.
const FILL_CHUNK: usize = 1024;

/// Encoded rows by id. Every method takes the lock once, for work proportional to its arguments,
/// except [`RowStore::fill`], which takes it once per [`FILL_CHUNK`] rows and lets the writer's
/// calls waiting for it go first between chunks.
#[derive(Default)]
pub struct RowStore {
    inner: RwLock<Inner>,
    /// Calls other than fills waiting for the write lock.
    writers: AtomicUsize,
}

impl RowStore {
    // A panic aborts the process, so a poisoned lock cannot be observed; take the data either way.
    fn read(&self) -> RwLockReadGuard<'_, Inner> {
        self.inner
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn write(&self) -> RwLockWriteGuard<'_, Inner> {
        self.writers.fetch_add(1, Ordering::SeqCst);
        let inner = self.write_unannounced();
        self.writers.fetch_sub(1, Ordering::SeqCst);
        inner
    }

    fn write_unannounced(&self) -> RwLockWriteGuard<'_, Inner> {
        self.inner
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Drops the rows of `ids`, whose records were replaced, and voids any fill of them in flight.
    pub fn invalidate(&self, ids: &[i64]) {
        let mut inner = self.write();
        for &id in ids {
            inner.generation += 1;
            let generation = inner.generation;
            let old = inner.slots.insert(
                id,
                Slot {
                    generation,
                    row: None,
                },
            );
            inner.take(old.and_then(|slot| slot.row));
        }
    }

    /// The rows of `ids` as they are now, in order. Ids without a row are left for [`RowStore::fill`].
    pub fn snapshot(&self, ids: Vec<i64>) -> Snapshot {
        let inner = self.read();
        let (generations, rows) = ids
            .iter()
            .map(|id| match inner.slots.get(id) {
                Some(slot) => (slot.generation, slot.row.clone()),
                None => (0, None),
            })
            .unzip();
        Snapshot {
            ids,
            generations,
            rows,
            versioned: false,
        }
    }

    /// The rows of `ids` at the record `versions` the caller gives, in order: a row is only taken where
    /// it was filled from that version. For a backend that numbers the records of an id itself, with
    /// numbers that only grow; it never calls [`RowStore::invalidate`], and a later version simply
    /// wins when filled.
    pub fn snapshot_at(&self, ids: Vec<i64>, versions: Vec<u64>) -> Snapshot {
        let inner = self.read();
        let rows = ids
            .iter()
            .zip(&versions)
            .map(|(id, &version)| match inner.slots.get(id) {
                Some(slot) if slot.generation == version => slot.row.clone(),
                _ => None,
            })
            .collect();
        Snapshot {
            ids,
            generations: versions,
            rows,
            versioned: true,
        }
    }

    /// Gives the missing rows at `positions` of `snapshot`, encoded from the records the snapshot was
    /// taken against. The snapshot always takes them; the store keeps each only if its id has not
    /// been replaced since (for [`RowStore::snapshot_at`], only if no later version was kept).
    pub fn fill(
        &self,
        snapshot: &mut Snapshot,
        positions: &[usize],
        rows: Vec<Row>,
    ) -> Result<(), Error> {
        if let Some(&position) = positions.iter().find(|&&p| p >= snapshot.ids.len()) {
            return Err(Error::OutOfRange(position));
        }
        // Each row is kept or not on its own, so the lock is taken per chunk of rows: the writer's
        // invalidations never wait for more than one chunk of a large fill.
        let mut rows = rows.into_iter();
        for chunk in positions.chunks(FILL_CHUNK) {
            // A released lock is retaken at once by the thread that released it, so step aside.
            while self.writers.load(Ordering::SeqCst) != 0 {
                std::thread::yield_now();
            }
            let mut inner = self.write_unannounced();
            for (&position, row) in chunk.iter().zip(rows.by_ref()) {
                let id = snapshot.ids[position];
                let generation = snapshot.generations[position];
                // An id without a slot was never replaced, so its fill is current.
                let current = inner.slots.get(&id).is_none_or(|slot| {
                    (slot.generation == generation && slot.row.is_none())
                        || (snapshot.versioned && slot.generation < generation)
                });
                if current {
                    inner.keep(&row);
                    let old = inner.slots.insert(
                        id,
                        Slot {
                            generation,
                            row: Some(row.clone()),
                        },
                    );
                    inner.take(old.and_then(|slot| slot.row));
                }
                snapshot.rows[position] = Some(row);
            }
        }
        Ok(())
    }

    pub fn stats(&self) -> Stats {
        let inner = self.read();
        Stats {
            rows: inner.rows,
            bytes: inner.bytes,
            ids: inner.slots.len(),
        }
    }
}

/// The rows of one query, in its order. Owns references to its rows, so it stays valid however the
/// store changes after it was taken.
#[derive(Default)]
pub struct Snapshot {
    ids: Vec<i64>,
    generations: Vec<u64>,
    rows: Vec<Option<Row>>,
    /// Taken by [`RowStore::snapshot_at`]: `generations` are the caller's record versions.
    versioned: bool,
}

impl Snapshot {
    pub fn len(&self) -> usize {
        self.ids.len()
    }

    pub fn is_empty(&self) -> bool {
        self.ids.is_empty()
    }

    /// Positions of the rows still to fill, ascending.
    pub fn missing(&self) -> Vec<usize> {
        (0..self.rows.len())
            .filter(|&p| self.rows[p].is_none())
            .collect()
    }

    /// `start..stop` clamped to the snapshot, as a Python slice would be.
    fn clamp(&self, start: usize, stop: usize) -> Range<usize> {
        let stop = stop.min(self.rows.len());
        start.min(stop)..stop
    }

    /// The length of [`Snapshot::write`]'s output for the same arguments.
    pub fn assembled_len(
        &self,
        start: usize,
        stop: usize,
        prefix: &[u8],
        suffix: &[u8],
    ) -> Result<usize, Error> {
        let range = self.clamp(start, stop);
        let commas = range.len().saturating_sub(1);
        let mut len = prefix.len() + suffix.len() + commas;
        for position in range {
            match &self.rows[position] {
                Some(row) => len += row.len(),
                None => return Err(Error::Missing(position)),
            }
        }
        Ok(len)
    }

    /// Writes `prefix`, the rows `start..stop` joined by commas, and `suffix` into `out`, which must be
    /// exactly [`Snapshot::assembled_len`] bytes; all of `out` is initialised on success. `out` may be
    /// uninitialised, so a large buffer need not be zeroed first.
    pub fn write(
        &self,
        start: usize,
        stop: usize,
        prefix: &[u8],
        suffix: &[u8],
        out: &mut [MaybeUninit<u8>],
    ) -> Result<(), Error> {
        let range = self.clamp(start, stop);
        let first = range.start;
        let len = out.len();
        let mut at = 0;
        let mut put = |bytes: &[u8]| -> Result<(), Error> {
            let end = at + bytes.len();
            let dest = out.get_mut(at..end).ok_or(Error::OutOfRange(len))?;
            dest.write_copy_of_slice(bytes);
            at = end;
            Ok(())
        };
        put(prefix)?;
        for position in range {
            if position > first {
                put(b",")?;
            }
            match &self.rows[position] {
                Some(row) => put(row)?,
                None => return Err(Error::Missing(position)),
            }
        }
        put(suffix)?;
        if at == len {
            Ok(())
        } else {
            Err(Error::OutOfRange(at))
        }
    }
}

/// The elements of a JSON array of `expected` rows, as rows, exactly as written between its commas.
///
/// The bytes are trusted to be JSON from the encoder; only strings and nesting are tracked, which is
/// what finding the top-level commas needs.
pub fn rows_of_array(array: &[u8], expected: usize) -> Result<Vec<Row>, Error> {
    let not_array = Error::NotArray {
        expected,
        found: None,
    };
    if array.len() < 2 || array[0] != b'[' || array[array.len() - 1] != b']' {
        return Err(not_array);
    }
    let end = array.len() - 1;
    let mut rows = Vec::with_capacity(expected);
    let (mut depth, mut start, mut at) = (0usize, 1, 1);
    while at < end {
        match array[at] {
            b'"' => {
                // Most of a row is strings: skip to the closing quote, past escapes.
                at += 1;
                loop {
                    let rest = array.get(at..end).ok_or_else(|| not_array.clone())?;
                    at += memchr2(b'"', b'\\', rest).ok_or_else(|| not_array.clone())?;
                    if array[at] == b'"' {
                        break;
                    }
                    at += 2;
                }
            }
            b'[' | b'{' => depth += 1,
            b']' | b'}' => depth = depth.checked_sub(1).ok_or_else(|| not_array.clone())?,
            b',' if depth == 0 => {
                rows.push(Row::from(&array[start..at]));
                start = at + 1;
            }
            _ => {}
        }
        at += 1;
    }
    if depth != 0 {
        return Err(not_array);
    }
    if end > 1 {
        rows.push(Row::from(&array[start..end]));
    }
    if rows.len() != expected {
        return Err(Error::NotArray {
            expected,
            found: Some(rows.len()),
        });
    }
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, AtomicU64};
    use std::sync::Mutex;
    use std::thread;
    use std::time::{Duration, Instant};

    use super::*;

    impl Snapshot {
        /// [`Snapshot::write`] into a new buffer.
        fn assemble(
            &self,
            start: usize,
            stop: usize,
            prefix: &[u8],
            suffix: &[u8],
        ) -> Result<Vec<u8>, Error> {
            let len = self.assembled_len(start, stop, prefix, suffix)?;
            let mut out = Vec::with_capacity(len);
            self.write(
                start,
                stop,
                prefix,
                suffix,
                &mut out.spare_capacity_mut()[..len],
            )?;
            // SAFETY: `write` succeeded, so it initialised all `len` bytes.
            unsafe { out.set_len(len) };
            Ok(out)
        }
    }

    fn rows(items: &[&str]) -> Vec<Row> {
        items
            .iter()
            .map(|item| Row::from(item.as_bytes()))
            .collect()
    }

    fn text(snapshot: &Snapshot) -> String {
        String::from_utf8(snapshot.assemble(0, usize::MAX, b"[", b"]").unwrap()).unwrap()
    }

    fn stats(rows: usize, bytes: usize, ids: usize) -> Stats {
        Stats { rows, bytes, ids }
    }

    #[test]
    fn versioned_rows_are_kept_for_their_version_only() {
        let store = RowStore::default();
        // A reader at version 1 and a reader at version 2 of id 7; the newer fill lands first.
        let mut old = store.snapshot_at(vec![7, 8], vec![1, 1]);
        let mut new = store.snapshot_at(vec![7], vec![2]);
        assert_eq!((old.missing(), new.missing()), (vec![0, 1], vec![0]));
        store.fill(&mut new, &[0], rows(&["n"])).unwrap();
        store.fill(&mut old, &[0, 1], rows(&["o", "p"])).unwrap();
        assert_eq!((text(&old), text(&new)), ("[o,p]".into(), "[n]".into()));
        // The older row was not kept over the newer one; 8 was kept at version 1.
        let again = store.snapshot_at(vec![7, 8, 7], vec![2, 1, 1]);
        assert_eq!(again.missing(), vec![2]);
        assert_eq!(store.stats(), stats(2, 2, 2));
        // A later version replaces the kept row once filled.
        let mut later = store.snapshot_at(vec![8], vec![5]);
        store.fill(&mut later, &[0], rows(&["qq"])).unwrap();
        assert_eq!(store.stats(), stats(2, 3, 2));
        let at_one = store.snapshot_at(vec![8], vec![1]);
        assert_eq!(at_one.missing(), vec![0]);
    }

    #[test]
    fn rows_of_an_array_join_back_to_it() {
        let array = r#"[{"a":"x,]}\"","b":[1,{"c":2}]},null,"\\é,",3.5,[]]"#.as_bytes();
        let store = RowStore::default();
        let mut snapshot = store.snapshot(vec![7, 8, 9, 10, 11]);
        let filled = rows_of_array(array, 5).unwrap();
        assert_eq!(&*filled[2], r#""\\é,""#.as_bytes());
        store.fill(&mut snapshot, &[0, 1, 2, 3, 4], filled).unwrap();
        assert_eq!(snapshot.assemble(0, 5, b"[", b"]").unwrap(), array);
        assert_eq!(snapshot.assemble(3, 9, b",", b"").unwrap(), b",3.5,[]");
        assert_eq!(snapshot.assemble(7, 9, b"", b"").unwrap(), b"");
        assert_eq!(rows_of_array(b"[]", 0).unwrap(), Vec::<Row>::new());
        assert_eq!(rows_of_array(b"[{}]", 1).unwrap(), rows(&["{}"]));
        let not_array = Error::NotArray {
            expected: 1,
            found: None,
        };
        for bad in [
            &b""[..],
            b"[",
            b"]",
            b"{}",
            b"[\"]",
            b"[{]",
            b"[}]",
            b"[1]]",
            b"[\"\\\"]",
            b"[\"\\]",
        ] {
            assert_eq!(rows_of_array(bad, 1), Err(not_array.clone()), "{bad:?}");
        }
        assert_eq!(
            rows_of_array(b"[1,2]", 3),
            Err(Error::NotArray {
                expected: 3,
                found: Some(2)
            })
        );
    }

    #[test]
    fn filled_rows_serve_later_snapshots_until_replaced() {
        let store = RowStore::default();
        store.invalidate(&[1, 2]);
        let mut first = store.snapshot(vec![2, 1]);
        assert_eq!(first.missing(), vec![0, 1]);
        store.fill(&mut first, &[0, 1], rows(&["b", "a"])).unwrap();
        let second = store.snapshot(vec![1, 2]);
        assert!(second.missing().is_empty());
        assert_eq!(text(&second), "[a,b]");
        assert_eq!(store.stats(), stats(2, 2, 2));
        // Snapshots keep their rows once the records are replaced; later ones encode them again.
        store.invalidate(&[1, 2]);
        assert_eq!(
            (text(&first), text(&second)),
            ("[b,a]".into(), "[a,b]".into())
        );
        assert_eq!(store.snapshot(vec![1, 2]).missing(), vec![0, 1]);
        assert_eq!(store.stats(), stats(0, 0, 2));
    }

    #[test]
    fn fill_of_a_replaced_record_is_not_kept() {
        let store = RowStore::default();
        store.invalidate(&[1]);
        // The records are replaced while the reader encodes the old ones; 2 was never seen before.
        let mut old = store.snapshot(vec![1, 2, 3]);
        store.invalidate(&[1, 2]);
        store
            .fill(&mut old, &[0, 1, 2], rows(&["one", "two", "three"]))
            .unwrap();
        // The reader still answers from the records its query selected...
        assert_eq!(text(&old), "[one,two,three]");
        // ...but a later query must encode the new ones.
        assert_eq!(store.snapshot(vec![1, 2, 3]).missing(), vec![0, 1]);
        assert_eq!(store.stats().rows, 1);
    }

    #[test]
    fn fills_of_many_chunks_keep_every_current_row() {
        let count = 3 * FILL_CHUNK + 7;
        // Ids of any value, which hash apart
        let ids: Vec<i64> = (0..count as i64 - 2)
            .map(|i| (i << 40) - 500 * (1 << 40))
            .chain([i64::MIN, i64::MAX])
            .collect();
        let store = RowStore::default();
        let mut snapshot = store.snapshot(ids.clone());
        // One id in the last chunk is replaced while the reader encodes it.
        store.invalidate(&[ids[count - 2]]);
        let encoded: Vec<String> = ids.iter().map(|id| id.to_string()).collect();
        let positions: Vec<usize> = (0..count).collect();
        let filled = encoded.iter().map(|text| Row::from(text.as_bytes()));
        store
            .fill(&mut snapshot, &positions, filled.collect())
            .unwrap();
        assert_eq!(text(&snapshot), format!("[{}]", encoded.join(",")));
        assert_eq!(store.snapshot(ids.clone()).missing(), vec![count - 2]);
        assert_eq!(store.stats().rows, count - 1);
        let reversed = store.snapshot(ids[..count - 2].iter().rev().copied().collect());
        let expected: Vec<&str> = encoded[..count - 2]
            .iter()
            .rev()
            .map(String::as_str)
            .collect();
        assert_eq!(text(&reversed), format!("[{}]", expected.join(",")));
    }

    #[test]
    fn large_fills_let_invalidations_through() {
        // The writer's invalidations wait for one chunk of a reader's fill, not for all of it.
        let count = 1_000_000;
        let store = Arc::new(RowStore::default());
        let ids: Vec<i64> = (0..count as i64).collect();
        // The ids are known, as a state's are once their records were stored: the fill does not grow the map.
        store.invalidate(&ids);
        let mut snapshot = store.snapshot(ids);
        let positions: Vec<usize> = (0..count).collect();
        let filled: Vec<Row> = (0..count).map(|_| Row::from(&b"row"[..])).collect();
        let done = Arc::new(AtomicBool::new(false));
        let writer = {
            let (store, done) = (store.clone(), done.clone());
            thread::spawn(move || {
                let mut longest = Duration::ZERO;
                while !done.load(Ordering::SeqCst) {
                    let begin = Instant::now();
                    store.invalidate(&[-1]);
                    longest = longest.max(begin.elapsed());
                }
                longest
            })
        };
        let begin = Instant::now();
        store.fill(&mut snapshot, &positions, filled).unwrap();
        let fill = begin.elapsed();
        done.store(true, Ordering::SeqCst);
        let longest = writer.join().unwrap();
        assert!(longest < fill / 8, "{longest:?} of {fill:?}");
        assert_eq!(store.stats().rows, count);
    }

    #[test]
    fn errors_instead_of_panics() {
        let store = RowStore::default();
        let mut snapshot = store.snapshot(vec![1, 2]);
        assert_eq!(snapshot.assemble(0, 2, b"", b""), Err(Error::Missing(0)));
        assert_eq!(
            store.fill(&mut snapshot, &[2], rows(&["x"])),
            Err(Error::OutOfRange(2))
        );
        store.fill(&mut snapshot, &[1], rows(&["x"])).unwrap();
        assert_eq!(snapshot.assemble(1, 2, b"", b"").unwrap(), b"x");
        let mut short = [MaybeUninit::new(0u8); 1];
        assert!(snapshot.write(1, 2, b"[", b"]", &mut short).is_err());
        let mut long = [MaybeUninit::new(0u8); 9];
        assert!(snapshot.write(1, 2, b"[", b"]", &mut long).is_err());
        assert!(store.snapshot(vec![]).is_empty());
    }

    #[test]
    fn concurrent_fills_never_keep_a_replaced_record() {
        // Readers fill id 0 with the version they snapshotted while a writer keeps replacing it.
        let store = Arc::new(RowStore::default());
        let version = Arc::new(AtomicU64::new(0));
        let lock = Arc::new(Mutex::new(()));
        store.invalidate(&[0]);
        let readers: Vec<_> = (0..4)
            .map(|_| {
                let (store, version, lock) = (store.clone(), version.clone(), lock.clone());
                thread::spawn(move || {
                    for _ in 0..2000 {
                        // The snapshot and the record it encodes are read together, as a state does.
                        let (mut snapshot, seen) = {
                            let _held = lock.lock().unwrap();
                            (store.snapshot(vec![0]), version.load(Ordering::SeqCst))
                        };
                        if snapshot.missing().is_empty() {
                            let row = snapshot.assemble(0, 1, b"", b"").unwrap();
                            let served: u64 = std::str::from_utf8(&row).unwrap().parse().unwrap();
                            assert_eq!(served, seen);
                        } else {
                            store
                                .fill(&mut snapshot, &[0], rows(&[&seen.to_string()]))
                                .unwrap();
                        }
                    }
                })
            })
            .collect();
        for next in 1..2000u64 {
            let _held = lock.lock().unwrap();
            version.store(next, Ordering::SeqCst);
            store.invalidate(&[0]);
        }
        for reader in readers {
            reader.join().unwrap();
        }
    }
}
