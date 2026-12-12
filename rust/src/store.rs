//! The keyed latest-record index of a state, with typed columns to filter and order its records.
//!
//! Each key gets a row the first time it is seen, numbered from 0, and every insert gives the row a
//! new version from one counter, so a version names one record of one row. A reader takes a
//! [`View`]: `Arc`s of the fixed-size chunks of rows at one instant. A writer changing a chunk a view
//! holds copies it first, so a view never changes and a write copies at most [`CHUNK`] rows.
//!
//! Values of other columns are read from the records by the caller when a query first needs them,
//! and cached by row and version. Rows are ordered by key as DuckDB's `ORDER BY key ASC NULLS FIRST`,
//! and that order is kept, so a query only sorts the rows that are new since the last one.

use std::cmp::Ordering;
use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::sync::{Arc, Mutex, MutexGuard};

/// Rows per chunk: the most a writer copies for one insert.
pub const CHUNK: usize = 256;

/// A value of a key or filter column, as DuckDB compares it. Integers, timestamps (microseconds
/// from the epoch), dates (days from the epoch) and times (microseconds from midnight) are all `Int`.
#[derive(Clone, Debug)]
pub enum Value {
    Null,
    Int(i64),
    Float(f64),
    Bool(bool),
    Str(Arc<str>),
}

impl Value {
    fn rank(&self) -> u8 {
        match self {
            Value::Null => 0,
            Value::Int(_) => 1,
            Value::Float(_) => 2,
            Value::Bool(_) => 3,
            Value::Str(_) => 4,
        }
    }
}

/// DuckDB's order of doubles: `-0.0` equals `0.0`, and NaN equals itself and follows everything.
fn cmp_f64(a: f64, b: f64) -> Ordering {
    match (a.is_nan(), b.is_nan()) {
        (true, true) => Ordering::Equal,
        (true, false) => Ordering::Greater,
        (false, true) => Ordering::Less,
        (false, false) => a.partial_cmp(&b).unwrap_or(Ordering::Equal),
    }
}

/// `ORDER BY ... ASC NULLS FIRST` for one column: nulls first, then by value. Strings compare by
/// their UTF-8 bytes, which is DuckDB's default collation (and code point order).
pub fn cmp_values(a: &Value, b: &Value) -> Ordering {
    match (a, b) {
        (Value::Int(a), Value::Int(b)) => a.cmp(b),
        (Value::Float(a), Value::Float(b)) => cmp_f64(*a, *b),
        (Value::Bool(a), Value::Bool(b)) => a.cmp(b),
        (Value::Str(a), Value::Str(b)) => a.as_bytes().cmp(b.as_bytes()),
        // A column holds one kind, so this only orders nulls first.
        _ => a.rank().cmp(&b.rank()),
    }
}

/// Keys in order, column by column.
pub fn cmp_keys(a: &[Value], b: &[Value]) -> Ordering {
    a.iter()
        .zip(b)
        .map(|(a, b)| cmp_values(a, b))
        .find(|ordering| ordering.is_ne())
        .unwrap_or_else(|| a.len().cmp(&b.len()))
}

/// Equal keys are one row. For the finite values a key holds, this is Python's equality of the
/// values the caller read them from: `-0.0` and `0.0` are one key, as they are one dict key.
impl PartialEq for Value {
    fn eq(&self, other: &Self) -> bool {
        self.rank() == other.rank() && cmp_values(self, other).is_eq()
    }
}

impl Eq for Value {}

impl Hash for Value {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.rank().hash(state);
        match self {
            Value::Null => {}
            Value::Int(value) => value.hash(state),
            // `+ 0.0` turns `-0.0` into `0.0`, which it equals.
            Value::Float(value) => (value + 0.0).to_bits().hash(state),
            Value::Bool(value) => value.hash(state),
            Value::Str(value) => value.hash(state),
        }
    }
}

/// A comparison of a filter, of the order of its two sides: `Ordering::is_lt` is `<`, and so on.
pub type Op = fn(Ordering) -> bool;

/// SQL's comparison: never true where either side is null.
pub fn test(op: Op, a: &Value, b: &Value) -> bool {
    !matches!(a, Value::Null) && !matches!(b, Value::Null) && op(cmp_values(a, b))
}

/// Where a column's values come from.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Source {
    /// The `n`th key column.
    Key(usize),
    /// The `n`th column given to [`View::select`].
    Column(usize),
}

/// The other side of a comparison.
#[derive(Clone, Debug)]
pub enum Operand {
    Value(Value),
    Column(Source),
}

/// `column op operand`. The planner only builds conditions whose two sides are of one kind.
#[derive(Clone, Debug)]
pub struct Condition {
    pub column: Source,
    pub op: Op,
    pub operand: Operand,
}

#[derive(Debug, Eq, PartialEq)]
pub enum Error {
    /// A value the caller could not read as its column's kind: the query is for DuckDB to answer.
    Untyped,
    /// More rows than row numbers.
    Full,
    /// An insert after [`Store::refuse`].
    Refused,
}

/// Up to [`CHUNK`] rows. Keys never change, so a copy shares them.
struct Chunk<O> {
    keys: Vec<Arc<[Value]>>,
    objects: Vec<O>,
    versions: Vec<u64>,
}

impl<O> Chunk<O> {
    fn new() -> Self {
        Chunk {
            keys: Vec::with_capacity(CHUNK),
            objects: Vec::with_capacity(CHUNK),
            versions: Vec::with_capacity(CHUNK),
        }
    }
}

struct Inner<O> {
    index: HashMap<Arc<[Value]>, u32>,
    chunks: Vec<Arc<Chunk<O>>>,
    version: u64,
    /// Set by [`Store::refuse`]: the caller keeps the state elsewhere from then on.
    refused: bool,
}

/// Values of one column, by row, each with the version of the record it was read from. `None` is a
/// value that is not of the column's kind.
pub struct Column {
    chunks: Vec<Arc<ColumnChunk>>,
}

struct ColumnChunk {
    versions: Vec<u64>,
    values: Vec<Option<Value>>,
}

/// What the writer gives back from an insert, to drop once it no longer holds the store's lock:
/// dropping an object can run arbitrary code.
pub struct Released<O> {
    pub replaced: Option<O>,
    _chunk: Option<Arc<Chunk<O>>>,
}

/// A state's records by key. `O` is the record (a Python object in the bindings).
pub struct Store<O> {
    inner: Mutex<Inner<O>>,
    /// Rows `0..len` ordered by key, for the most rows any query has seen.
    order: Mutex<Arc<Vec<u32>>>,
    /// Columns read so far, by the caller's column number. Each is kept for the life of the store, so
    /// they are bounded by the columns the caller describes, not by the queries: about 32 bytes per
    /// row per column filtered on, plus a copy of each string value.
    columns: Mutex<HashMap<usize, Arc<Column>>>,
    /// The version of each row the caller last took from [`Store::changes`].
    taken: Mutex<Vec<u64>>,
}

impl<O> Default for Store<O> {
    fn default() -> Self {
        Store {
            inner: Mutex::new(Inner {
                index: HashMap::new(),
                chunks: Vec::new(),
                version: 0,
                refused: false,
            }),
            order: Mutex::new(Arc::new(Vec::new())),
            columns: Mutex::new(HashMap::new()),
            taken: Mutex::new(Vec::new()),
        }
    }
}

// A panic aborts the process, so a poisoned lock cannot be observed; take the data either way.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Makes `chunk` the writer's own, copying it with `dup` if a view holds it; gives back the shared
/// chunk to release.
fn own<'a, O>(
    chunk: &'a mut Arc<Chunk<O>>,
    dup: &dyn Fn(&O) -> O,
) -> (&'a mut Chunk<O>, Option<Arc<Chunk<O>>>) {
    let mut released = None;
    if Arc::get_mut(chunk).is_none() {
        let mut copy = Chunk::new();
        copy.keys.extend_from_slice(&chunk.keys);
        copy.objects.extend(chunk.objects.iter().map(dup));
        copy.versions.extend_from_slice(&chunk.versions);
        released = Some(std::mem::replace(chunk, Arc::new(copy)));
    }
    let owned = Arc::get_mut(chunk).expect("the writer owns the chunk now");
    (owned, released)
}

impl<O> Store<O> {
    /// Makes `object` the record of `key`, adding a row for a new key. Returns the row, and what to
    /// drop after the call (which holds the lock only for map and chunk operations). `dup` copies an
    /// object, for a chunk a view still holds.
    pub fn upsert(
        &self,
        key: Vec<Value>,
        object: O,
        dup: &dyn Fn(&O) -> O,
    ) -> Result<(u32, Released<O>), Error> {
        let mut inner = lock(&self.inner);
        let inner = &mut *inner;
        if inner.refused {
            return Err(Error::Refused);
        }
        let version = inner.version + 1;
        if let Some(&row) = inner.index.get(key.as_slice()) {
            let (chunk, released) = own(&mut inner.chunks[row as usize / CHUNK], dup);
            let offset = row as usize % CHUNK;
            let replaced = std::mem::replace(&mut chunk.objects[offset], object);
            chunk.versions[offset] = version;
            inner.version = version;
            let released = Released {
                replaced: Some(replaced),
                _chunk: released,
            };
            return Ok((row, released));
        }
        let len = inner.index.len();
        let row = u32::try_from(len).map_err(|_| Error::Full)?;
        if len.is_multiple_of(CHUNK) {
            inner.chunks.push(Arc::new(Chunk::new()));
        }
        let key: Arc<[Value]> = key.into();
        let (chunk, released) = own(&mut inner.chunks[len / CHUNK], dup);
        chunk.keys.push(key.clone());
        chunk.objects.push(object);
        chunk.versions.push(version);
        inner.index.insert(key, row);
        inner.version = version;
        let released = Released {
            replaced: None,
            _chunk: released,
        };
        Ok((row, released))
    }

    /// Gives `row` a new version, for its record changed in place: what was read from the record
    /// before (rows, column values, [`Store::changes`]) is then out of date. None for no such row.
    pub fn touch(&self, row: u32, dup: &dyn Fn(&O) -> O) -> Option<Released<O>> {
        let mut inner = lock(&self.inner);
        let inner = &mut *inner;
        if row as usize >= inner.index.len() {
            return None;
        }
        inner.version += 1;
        let (chunk, released) = own(&mut inner.chunks[row as usize / CHUNK], dup);
        chunk.versions[row as usize % CHUNK] = inner.version;
        Some(Released {
            replaced: None,
            _chunk: released,
        })
    }

    /// Refuses every later insert, for a record the caller cannot key: a view taken after this call
    /// holds every record the store accepted.
    pub fn refuse(&self) {
        lock(&self.inner).refused = true;
    }

    /// Every row's record and version as of now. Holds the lock for one `Arc` copy per chunk.
    pub fn view(&self) -> View<O> {
        let inner = lock(&self.inner);
        View {
            chunks: inner.chunks.clone(),
            len: inner.index.len(),
        }
    }

    /// The rows of `view` ordered by key. Sorts only the rows added since the order was last kept.
    pub fn order(&self, view: &View<O>) -> Arc<Vec<u32>> {
        let kept = lock(&self.order).clone();
        let len = view.len;
        if kept.len() == len {
            return kept;
        }
        if kept.len() > len {
            // A later view's order: its rows below `len`, still in order.
            return Arc::new(
                kept.iter()
                    .copied()
                    .filter(|&row| (row as usize) < len)
                    .collect(),
            );
        }
        let cmp = |a: &u32, b: &u32| cmp_keys(view.key(*a as usize), view.key(*b as usize));
        let mut fresh: Vec<u32> = (kept.len()..len).map(|row| row as u32).collect();
        fresh.sort_unstable_by(cmp);
        // Keys are unique, so each new row has one place among the kept ones.
        let mut order = Vec::with_capacity(len);
        let mut start = 0;
        for row in fresh {
            let at = start + kept[start..].partition_point(|kept| cmp(kept, &row).is_lt());
            order.extend_from_slice(&kept[start..at]);
            order.push(row);
            start = at;
        }
        order.extend_from_slice(&kept[start..]);
        let order = Arc::new(order);
        let mut stored = lock(&self.order);
        if stored.len() < order.len() {
            *stored = order.clone();
        }
        order
    }

    /// Column `number` for the rows of `view`, reading with `read` only the records whose version
    /// was not read before. `read` gives `None` for a value that is not of the column's kind.
    pub fn column<E>(
        &self,
        number: usize,
        view: &View<O>,
        mut read: impl FnMut(&O) -> Result<Option<Value>, E>,
    ) -> Result<Arc<Column>, E> {
        let cached = lock(&self.columns).get(&number).cloned();
        let mut chunks = Vec::with_capacity(view.chunks.len());
        let mut changed = cached.is_none();
        for (index, chunk) in view.chunks.iter().enumerate() {
            let old = cached.as_ref().and_then(|column| column.chunks.get(index));
            if let Some(old) = old {
                if old.versions == chunk.versions {
                    chunks.push(old.clone());
                    continue;
                }
            }
            changed = true;
            let mut values = Vec::with_capacity(chunk.versions.len());
            for (offset, (object, &version)) in
                chunk.objects.iter().zip(&chunk.versions).enumerate()
            {
                let reuse = old.filter(|old| old.versions.get(offset) == Some(&version));
                match reuse.and_then(|old| old.values.get(offset)) {
                    Some(value) => values.push(value.clone()),
                    None => values.push(read(object)?),
                }
            }
            chunks.push(Arc::new(ColumnChunk {
                versions: chunk.versions.clone(),
                values,
            }));
        }
        let column = Arc::new(Column { chunks });
        if changed {
            lock(&self.columns).insert(number, column.clone());
        }
        Ok(column)
    }

    /// The rows of `view` whose version changed since the last call, which the caller now takes.
    pub fn changes(&self, view: &View<O>) -> Vec<u32> {
        let mut taken = lock(&self.taken);
        let len = taken.len().max(view.len);
        taken.resize(len, 0);
        let mut rows = Vec::new();
        let versions = view.chunks.iter().flat_map(|chunk| &chunk.versions);
        for (row, &version) in versions.enumerate() {
            if taken[row] != version {
                taken[row] = version;
                rows.push(row as u32);
            }
        }
        rows
    }
}

/// The records of a store at one instant.
pub struct View<O> {
    chunks: Vec<Arc<Chunk<O>>>,
    len: usize,
}

impl<O> View<O> {
    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn object(&self, row: usize) -> Option<&O> {
        self.chunks.get(row / CHUNK)?.objects.get(row % CHUNK)
    }

    pub fn version(&self, row: usize) -> Option<u64> {
        self.chunks
            .get(row / CHUNK)?
            .versions
            .get(row % CHUNK)
            .copied()
    }

    fn key(&self, row: usize) -> &[Value] {
        &self.chunks[row / CHUNK].keys[row % CHUNK]
    }

    fn value<'a>(
        &'a self,
        columns: &'a [Arc<Column>],
        source: Source,
        row: usize,
    ) -> Result<&'a Value, Error> {
        match source {
            Source::Key(n) => Ok(&self.key(row)[n]),
            Source::Column(n) => columns[n].chunks[row / CHUNK].values[row % CHUNK]
                .as_ref()
                .ok_or(Error::Untyped),
        }
    }

    /// The rows of `order` for which every condition holds, in order. A condition only reads a
    /// column for rows the conditions before it kept, as SQL's `AND` would.
    pub fn select(
        &self,
        order: &[u32],
        columns: &[Arc<Column>],
        conditions: &[Condition],
    ) -> Result<Vec<u32>, Error> {
        if conditions.is_empty() {
            return Ok(order.to_vec());
        }
        // Rows are tested in row order, the order their values lie in, and the rows kept are then
        // taken in `order`: the same conditions are tested on the same rows either way.
        let mut keep = vec![false; self.len];
        for &row in order {
            keep[row as usize] = true;
        }
        for (row, kept) in keep.iter_mut().enumerate().filter(|(_, kept)| **kept) {
            for condition in conditions {
                let left = self.value(columns, condition.column, row)?;
                let right = match &condition.operand {
                    Operand::Value(value) => value,
                    Operand::Column(source) => self.value(columns, *source, row)?,
                };
                if !test(condition.op, left, right) {
                    *kept = false;
                    break;
                }
            }
        }
        Ok(order
            .iter()
            .copied()
            .filter(|&row| keep[row as usize])
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[allow(clippy::ptr_arg)]
    fn dup(object: &String) -> String {
        object.clone()
    }

    fn upsert(store: &Store<String>, key: Value, object: &str) -> (u32, Released<String>) {
        store.upsert(vec![key], object.to_string(), &dup).unwrap()
    }

    fn objects(view: &View<String>, rows: &[u32]) -> Vec<String> {
        rows.iter()
            .map(|&row| view.object(row as usize).cloned().unwrap_or_default())
            .collect()
    }

    #[test]
    fn test_latest_record_per_key() {
        let store = Store::default();
        let (a, _) = upsert(&store, Value::Str("a".into()), "a1");
        let (b, _) = upsert(&store, Value::Str("b".into()), "b1");
        let (again, released) = upsert(&store, Value::Str("a".into()), "a2");
        assert_eq!((a, b, again), (0, 1, 0));
        assert_eq!(released.replaced.as_deref(), Some("a1"));
        let view = store.view();
        assert_eq!(objects(&view, &[0, 1]), ["a2", "b1"]);
        assert_eq!(
            (view.len(), view.version(0), view.version(1)),
            (2, Some(3), Some(2))
        );
        assert_eq!(store.changes(&view), [0, 1]);
        assert!(store.changes(&store.view()).is_empty());
        // A touched row, a replaced one and a new one change; a touched row keeps its record.
        let released = store.touch(1, &dup).unwrap();
        assert!(released._chunk.is_some());
        assert_eq!(store.view().version(1), Some(4));
        upsert(&store, Value::Str("c".into()), "c1");
        assert_eq!(store.changes(&store.view()), [1, 2]);
        assert!(store.touch(3, &dup).is_none());
        store.refuse();
        assert_eq!(
            store.upsert(vec![Value::Null], String::new(), &dup).err(),
            Some(Error::Refused)
        );
        assert_eq!(objects(&store.view(), &[0, 1, 2]), ["a2", "b1", "c1"]);
    }

    #[test]
    fn test_view_is_unchanged_by_later_writes() {
        let store = Store::default();
        for i in 0..(CHUNK + 10) {
            upsert(&store, Value::Int(i as i64), &format!("v{i}"));
        }
        let view = store.view();
        // Replace a record in a held chunk, and append to the held last chunk.
        assert!(upsert(&store, Value::Int(3), "new").1._chunk.is_some());
        upsert(&store, Value::Int(-1), "appended");
        assert_eq!(view.len(), CHUNK + 10);
        assert_eq!(objects(&view, &[3]), ["v3"]);
        assert_eq!(view.object(CHUNK + 10), None);
        let later = store.view();
        assert_eq!(
            objects(&later, &[3, CHUNK as u32 + 10]),
            ["new", "appended"]
        );
        // Nothing holds the chunk now, so it is written in place.
        drop((view, later));
        assert!(upsert(&store, Value::Int(4), "again").1._chunk.is_none());
    }

    #[test]
    fn test_order_is_duckdb_order() {
        let store = Store::default();
        let keys = [
            vec![Value::Str("b".into()), Value::Float(1.0)],
            vec![Value::Null, Value::Float(2.0)],
            vec![Value::Str("a".into()), Value::Float(f64::INFINITY)],
            vec![Value::Str("a".into()), Value::Null],
            vec![Value::Str("é".into()), Value::Float(-1.0)],
            vec![Value::Str("Z".into()), Value::Float(0.0)],
            vec![Value::Str("a".into()), Value::Float(-0.5)],
            // The same key as the one before it: `-0.0` is `0.0`.
            vec![Value::Str("Z".into()), Value::Float(-0.0)],
        ];
        for (i, key) in keys.iter().enumerate() {
            store.upsert(key.clone(), i.to_string(), &dup).unwrap();
        }
        let view = store.view();
        assert_eq!(view.len(), 7);
        let order = store.order(&view);
        assert_eq!(objects(&view, &order), ["1", "7", "3", "6", "2", "0", "4"]);
    }

    #[test]
    fn test_order_merges_new_rows() {
        let store = Store::default();
        let mut seed = 7u64;
        let mut views = Vec::new();
        for round in 0..5 {
            for _ in 0..(300 * (round + 1)) {
                seed = seed
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                let value = (seed >> 33) as i64 % 5000;
                upsert(&store, Value::Int(value), &value.to_string());
            }
            views.push(store.view());
        }
        // Each view in order, the older ones from the longer order kept since.
        for view in views.iter().chain(views.iter().rev()) {
            let mut expected: Vec<u32> = (0..view.len() as u32).collect();
            expected.sort_by(|a, b| cmp_keys(view.key(*a as usize), view.key(*b as usize)));
            assert_eq!(*store.order(view), expected);
        }
    }

    #[test]
    fn test_comparisons() {
        let ops: [Op; 6] = [
            Ordering::is_eq,
            Ordering::is_ne,
            Ordering::is_lt,
            Ordering::is_le,
            Ordering::is_gt,
            Ordering::is_ge,
        ];
        for op in ops {
            assert!(!test(op, &Value::Null, &Value::Int(1)));
            assert!(!test(op, &Value::Int(1), &Value::Null));
            assert!(!test(op, &Value::Null, &Value::Null));
        }
        assert!(test(
            Ordering::is_ne,
            &Value::Str("a".into()),
            &Value::Str("b".into())
        ));
        assert!(test(
            Ordering::is_le,
            &Value::Bool(false),
            &Value::Bool(true)
        ));
        assert!(test(
            Ordering::is_gt,
            &Value::Str("é".into()),
            &Value::Str("z".into())
        ));
        assert!(test(
            Ordering::is_eq,
            &Value::Float(f64::NAN),
            &Value::Float(f64::NAN)
        ));
        assert!(test(
            Ordering::is_lt,
            &Value::Float(1.0),
            &Value::Float(f64::NAN)
        ));
        assert!(test(
            Ordering::is_gt,
            &Value::Float(f64::NAN),
            &Value::Float(f64::INFINITY)
        ));
        assert_ne!(Value::Int(1), Value::Float(1.0));
    }

    #[test]
    fn test_select_and_columns() {
        let store = Store::default();
        for i in 0..2500i64 {
            upsert(&store, Value::Int(-i), &i.to_string());
        }
        let mut reads = 0;
        let read = |object: &String, reads: &mut usize| -> Result<Option<Value>, ()> {
            *reads += 1;
            Ok(match object.parse::<i64>() {
                Ok(n) if n % 7 == 0 => Some(Value::Null),
                Ok(n) => Some(Value::Int(n % 10)),
                Err(_) => None,
            })
        };
        let view = store.view();
        let column = store.column(0, &view, |o| read(o, &mut reads)).unwrap();
        assert_eq!(reads, 2500);
        let order = store.order(&view);
        let three = Condition {
            column: Source::Column(0),
            op: Ordering::is_eq,
            operand: Operand::Value(Value::Int(3)),
        };
        let key = |op: Op, value| Condition {
            column: Source::Key(0),
            op,
            operand: Operand::Value(Value::Int(value)),
        };
        let conditions = [three.clone(), key(Ordering::is_gt, -100)];
        let rows = view.select(&order, &[column], &conditions).unwrap();
        assert_eq!(
            objects(&view, &rows),
            ["93", "83", "73", "53", "43", "33", "23", "13", "3"]
        );
        // Only the replaced record is read again; an unreadable value makes the query DuckDB's,
        // but only where a condition reaches it.
        upsert(&store, Value::Int(-5), "x");
        let view = store.view();
        let column = store.column(0, &view, |o| read(o, &mut reads)).unwrap();
        assert_eq!(reads, 2501);
        let columns = [column];
        let order = store.order(&view);
        assert_eq!(
            view.select(&order, &columns, &conditions),
            Err(Error::Untyped)
        );
        let first = [key(Ordering::is_lt, -10), three];
        assert_eq!(view.select(&order, &columns, &first).unwrap().len(), 214);
        let same = [Condition {
            column: Source::Key(0),
            op: Ordering::is_eq,
            operand: Operand::Column(Source::Key(0)),
        }];
        assert_eq!(view.select(&order, &columns, &same).unwrap(), *order);
    }
}
