//! The keyed latest-record index behind `NativeState`, with filters evaluated over typed columns.
//!
//! Values are read from the records with the GIL held: key columns at insert, other columns when a
//! query first needs them. A value that is not exactly its column's Python type is reported (`None`),
//! and `state.py` answers that insert or query with DuckDB instead. The store's locks are never held
//! while waiting for the GIL or dropping a Python object; ordering and filtering run without the GIL.

use std::cmp::Ordering;
use std::os::raw::c_int;
use std::sync::Arc;

use csp_gateway::rows::RowStore;
use csp_gateway::store::{Condition, Error, Op, Operand, Source, Store, Value, View};
use csp_gateway::time::{days_from_civil, micros_from_civil};
use pyo3::buffer::PyBuffer;
use pyo3::exceptions::{PyIndexError, PyRuntimeError, PyValueError};
use pyo3::ffi;
use pyo3::prelude::*;
use pyo3::types::{PyBool, PyFloat, PyInt, PyList, PyString, PyTuple, PyType};

use crate::rows::{ids_of, PyRowStore, PySnapshot};

const INT: u8 = 0;
const FLOAT: u8 = 1;
const STR: u8 = 2;
const BOOL: u8 = 3;
const TIMESTAMP: u8 = 4;
const DATE: u8 = 5;
const TIME: u8 = 6;
const ENUM: u8 = 7;

/// Reads between which a column read lets other threads take the GIL.
const READS_PER_YIELD: usize = 16_384;

type Record = Py<PyAny>;

/// A column as `Store` takes it: `(path, classes, kind, members)`.
type ColumnArgs<'py> = (
    Vec<Bound<'py, PyString>>,
    Vec<Bound<'py, PyType>>,
    u8,
    Vec<(Bound<'py, PyAny>, Option<String>)>,
);

/// One column, as `state.py` describes it: the attribute path, the exact class of the object each
/// segment but the last is read from, and the kind of the value. An `ENUM` column holds the value
/// of each object it knows (its members, and None where None is NULL), by the object's address;
/// `_held` keeps them alive.
struct Spec {
    path: Vec<Py<PyString>>,
    classes: Vec<Py<PyType>>,
    kind: u8,
    members: Vec<(usize, Value)>,
    _held: Vec<Py<PyAny>>,
}

fn store_err(error: Error) -> PyErr {
    PyRuntimeError::new_err(format!("state store: {error:?}"))
}

/// The value at `spec`'s path, or None for a value that is not exactly its kind.
fn read(py: Python<'_>, record: &Bound<'_, PyAny>, spec: &Spec) -> PyResult<Option<Value>> {
    let mut object = record.clone();
    for (index, segment) in spec.path.iter().enumerate() {
        if index > 0 {
            if object.is_none() {
                return Ok(Some(Value::Null));
            }
            if !object.get_type().is(spec.classes[index - 1].bind(py)) {
                return Ok(None);
            }
        }
        object = match object.getattr(segment.bind(py)) {
            Ok(value) => value,
            Err(_) => return Ok(None),
        };
    }
    if spec.kind == ENUM {
        // Members and None are singletons: any other object (a member this column does not know, a
        // raw value) is not of the column's kind.
        let address = object.as_ptr() as usize;
        return Ok(spec
            .members
            .binary_search_by_key(&address, |&(member, _)| member)
            .ok()
            .map(|index| spec.members[index].1.clone()));
    }
    // SAFETY: `object` is a live object and the GIL is held.
    Ok(unsafe { value(object.as_ptr(), spec.kind) })
}

/// `object` as a value of `kind`, or None where it is not exactly that kind's Python type (or a
/// value DuckDB would not hold as it is: an int outside BIGINT, a float that is not finite, an
/// aware datetime or time, a string that is not valid UTF-8).
///
/// # Safety
/// `object` is a live object, and the GIL is held.
unsafe fn value(object: *mut ffi::PyObject, kind: u8) -> Option<Value> {
    if object == ffi::Py_None() {
        return Some(Value::Null);
    }
    match kind {
        INT => {
            if ffi::PyLong_CheckExact(object) == 0 {
                return None;
            }
            let mut overflow: c_int = 0;
            let number = ffi::PyLong_AsLongLongAndOverflow(object, &mut overflow);
            if overflow != 0 || (number == -1 && !ffi::PyErr_Occurred().is_null()) {
                ffi::PyErr_Clear();
                return None;
            }
            Some(Value::Int(number))
        }
        FLOAT => {
            if ffi::PyFloat_CheckExact(object) == 0 {
                return None;
            }
            let number = ffi::PyFloat_AS_DOUBLE(object);
            number.is_finite().then_some(Value::Float(number))
        }
        STR => {
            if ffi::PyUnicode_CheckExact(object) == 0 {
                return None;
            }
            let mut len: ffi::Py_ssize_t = 0;
            let text = ffi::PyUnicode_AsUTF8AndSize(object, &mut len);
            if text.is_null() {
                ffi::PyErr_Clear();
                return None;
            }
            let bytes = std::slice::from_raw_parts(text.cast::<u8>(), usize::try_from(len).ok()?);
            Some(Value::Str(std::str::from_utf8(bytes).ok()?.into()))
        }
        BOOL => {
            if object == ffi::Py_True() {
                Some(Value::Bool(true))
            } else if object == ffi::Py_False() {
                Some(Value::Bool(false))
            } else {
                None
            }
        }
        TIMESTAMP => {
            if ffi::PyDateTime_CheckExact(object) == 0
                || ffi::PyDateTime_DATE_GET_TZINFO(object) != ffi::Py_None()
            {
                return None;
            }
            Some(Value::Int(micros_from_civil(
                ffi::PyDateTime_GET_YEAR(object),
                ffi::PyDateTime_GET_MONTH(object) as u32,
                ffi::PyDateTime_GET_DAY(object) as u32,
                ffi::PyDateTime_DATE_GET_HOUR(object) as u32,
                ffi::PyDateTime_DATE_GET_MINUTE(object) as u32,
                ffi::PyDateTime_DATE_GET_SECOND(object) as u32,
                ffi::PyDateTime_DATE_GET_MICROSECOND(object) as u32,
            )))
        }
        DATE => {
            if ffi::PyDate_CheckExact(object) == 0 {
                return None;
            }
            Some(Value::Int(days_from_civil(
                ffi::PyDateTime_GET_YEAR(object),
                ffi::PyDateTime_GET_MONTH(object) as u32,
                ffi::PyDateTime_GET_DAY(object) as u32,
            )))
        }
        TIME => {
            if ffi::PyTime_CheckExact(object) == 0
                || ffi::PyDateTime_TIME_GET_TZINFO(object) != ffi::Py_None()
            {
                return None;
            }
            Some(Value::Int(
                i64::from(ffi::PyDateTime_TIME_GET_HOUR(object)) * 3_600_000_000
                    + i64::from(ffi::PyDateTime_TIME_GET_MINUTE(object)) * 60_000_000
                    + i64::from(ffi::PyDateTime_TIME_GET_SECOND(object)) * 1_000_000
                    + i64::from(ffi::PyDateTime_TIME_GET_MICROSECOND(object)),
            ))
        }
        _ => None,
    }
}

/// A constant of a condition, typed by Python for its column: None, bool, int (also timestamps,
/// dates and times), float or str.
fn constant(value: &Bound<'_, PyAny>) -> PyResult<Value> {
    if value.is_none() {
        Ok(Value::Null)
    } else if value.is_exact_instance_of::<PyBool>() {
        Ok(Value::Bool(value.extract()?))
    } else if value.is_exact_instance_of::<PyInt>() {
        let number = value
            .extract()
            .map_err(|_| PyValueError::new_err("int constant outside BIGINT"))?;
        Ok(Value::Int(number))
    } else if value.is_exact_instance_of::<PyFloat>() {
        Ok(Value::Float(value.extract()?))
    } else if value.is_exact_instance_of::<PyString>() {
        Ok(Value::Str(value.extract::<String>()?.into()))
    } else {
        Err(PyValueError::new_err("constant of an unknown kind"))
    }
}

/// Operators by the number `state.py` gives them.
const OPS: [Op; 6] = [
    Ordering::is_eq,
    Ordering::is_ne,
    Ordering::is_lt,
    Ordering::is_le,
    Ordering::is_gt,
    Ordering::is_ge,
];

/// The latest record per key of one state.
#[pyclass(module = "csp_gateway.csp_gateway.store", name = "Store", frozen)]
struct PyStore {
    store: Arc<Store<Record>>,
    record_type: Py<PyType>,
    specs: Arc<Vec<Spec>>,
    keys: usize,
}

#[pymethods]
impl PyStore {
    /// `columns` are `(path, classes, kind, members)`, the first `keys` of them the key columns in key
    /// order; `members` are the `(object, str or None)` values of an `ENUM` column, empty for other
    /// kinds.
    #[new]
    fn new(
        record_type: Bound<'_, PyType>,
        columns: Vec<Bound<'_, PyTuple>>,
        keys: usize,
    ) -> PyResult<Self> {
        let mut specs = Vec::with_capacity(columns.len());
        for column in columns {
            let (path, classes, kind, members): ColumnArgs<'_> = column.extract()?;
            if path.is_empty()
                || classes.len() + 1 != path.len()
                || kind > ENUM
                || (kind == ENUM) == members.is_empty()
            {
                return Err(PyValueError::new_err("invalid column"));
            }
            let mut values: Vec<(usize, Value)> = members
                .iter()
                .map(|(member, value)| {
                    let value = value
                        .as_deref()
                        .map_or(Value::Null, |text| Value::Str(text.into()));
                    (member.as_ptr() as usize, value)
                })
                .collect();
            values.sort_by_key(|&(member, _)| member);
            specs.push(Spec {
                path: path
                    .iter()
                    .map(|segment| Ok(PyString::intern(segment.py(), segment.to_str()?).unbind()))
                    .collect::<PyResult<_>>()?,
                classes: classes.into_iter().map(Bound::unbind).collect(),
                kind,
                members: values,
                _held: members
                    .into_iter()
                    .map(|(member, _)| member.unbind())
                    .collect(),
            });
        }
        if keys > specs.len() {
            return Err(PyValueError::new_err("more keys than columns"));
        }
        Ok(PyStore {
            store: Arc::new(Store::default()),
            record_type: record_type.unbind(),
            specs: Arc::new(specs),
            keys,
        })
    }

    /// Makes `record` the latest of its key and gives its row, or None, refusing it and every later
    /// record, where `record` is not exactly the state's type or a key value is not exactly its kind.
    fn upsert(&self, record: &Bound<'_, PyAny>) -> PyResult<Option<(u32, Option<Record>)>> {
        let py = record.py();
        let mut key = Vec::with_capacity(self.keys);
        if record.get_type().is(self.record_type.bind(py)) {
            for spec in self.specs.iter().take(self.keys) {
                match read(py, record, spec)? {
                    Some(value) => key.push(value),
                    None => break,
                }
            }
        }
        if key.len() < self.keys {
            self.store.refuse();
            return Ok(None);
        }
        let dup = |object: &Record| object.clone_ref(py);
        match self.store.upsert(key, record.clone().unbind(), &dup) {
            // The rest of `released` is dropped here, after the store's lock.
            Ok((row, released)) => Ok(Some((row, released.replaced))),
            Err(Error::Refused) => Ok(None),
            Err(error) => Err(store_err(error)),
        }
    }

    /// Gives `row` a new version, for its record changed in place.
    fn touch(&self, py: Python<'_>, row: u32) -> PyResult<()> {
        let dup = |object: &Record| object.clone_ref(py);
        // `released` is dropped after the store's lock.
        self.store
            .touch(row, &dup)
            .map(drop)
            .ok_or_else(|| PyIndexError::new_err("no such row"))
    }

    /// The records as they are now.
    fn view(&self) -> PyView {
        PyView {
            store: self.store.clone(),
            specs: self.specs.clone(),
            keys: self.keys,
            view: self.store.view(),
        }
    }

    fn __traverse__(&self, visit: pyo3::PyVisit<'_>) -> Result<(), pyo3::PyTraverseError> {
        visit.call(&self.record_type)
    }
}

/// The records of a store at one instant.
#[pyclass(module = "csp_gateway.csp_gateway.store", name = "View")]
struct PyView {
    store: Arc<Store<Record>>,
    specs: Arc<Vec<Spec>>,
    keys: usize,
    view: View<Record>,
}

impl PyView {
    fn rows(&self, py: Python<'_>, conditions: &Bound<'_, PyList>) -> PyResult<Option<Vec<u32>>> {
        let keys = self.keys;
        let mut numbers = Vec::new();
        let mut source = |number: usize| -> PyResult<Source> {
            if number < keys {
                return Ok(Source::Key(number));
            }
            if number >= self.specs.len() {
                return Err(PyIndexError::new_err("no such column"));
            }
            let position = numbers
                .iter()
                .position(|&n| n == number)
                .unwrap_or_else(|| {
                    numbers.push(number);
                    numbers.len() - 1
                });
            Ok(Source::Column(position))
        };
        let mut parsed = Vec::with_capacity(conditions.len());
        for condition in conditions.iter() {
            let (column, code, is_column, operand): (usize, u8, bool, Bound<'_, PyAny>) =
                condition.extract()?;
            let operand = if is_column {
                Operand::Column(source(operand.extract()?)?)
            } else {
                Operand::Value(constant(&operand)?)
            };
            parsed.push(Condition {
                column: source(column)?,
                op: *OPS
                    .get(usize::from(code))
                    .ok_or_else(|| PyValueError::new_err("unknown operator"))?,
                operand,
            });
        }
        let mut columns = Vec::with_capacity(numbers.len());
        let mut reads = 0usize;
        for &number in &numbers {
            let spec = &self.specs[number];
            let column = self.store.column(number, &self.view, |record| {
                reads += 1;
                if reads.is_multiple_of(READS_PER_YIELD) {
                    py.detach(|| ());
                }
                read(py, record.bind(py), spec)
            })?;
            columns.push(column);
        }
        let (store, view) = (&self.store, &self.view);
        // The only error is a value not of its column's kind
        Ok(py
            .detach(|| view.select(&store.order(view), &columns, &parsed))
            .ok())
    }

    /// The records of `rows`, or with `row_store` the tuple of [`PyView::query`].
    fn answer<'py>(
        &self,
        py: Python<'py>,
        rows: Vec<u32>,
        row_store: Option<&Bound<'py, PyRowStore>>,
    ) -> PyResult<Bound<'py, PyAny>> {
        match row_store {
            Some(row_store) => Ok(self.encoded(py, row_store, rows)?.into_any()),
            None => Ok(self.objects(py, rows)?.into_any()),
        }
    }

    fn objects<'py>(
        &self,
        py: Python<'py>,
        rows: impl IntoIterator<Item = u32>,
    ) -> PyResult<Bound<'py, PyList>> {
        let list = PyList::empty(py);
        for row in rows {
            let object = self
                .view
                .object(row as usize)
                .ok_or_else(|| PyIndexError::new_err("no such row"))?;
            list.append(object.bind(py))?;
        }
        Ok(list)
    }

    fn encoded<'py>(
        &self,
        py: Python<'py>,
        row_store: &Bound<'py, PyRowStore>,
        rows: Vec<u32>,
    ) -> PyResult<Bound<'py, PyTuple>> {
        let store: Arc<RowStore> = row_store.borrow().store.clone();
        let view = &self.view;
        let (snapshot, missing) = py
            .detach(|| {
                let versions = rows
                    .iter()
                    .map(|&row| view.version(row as usize))
                    .collect::<Option<Vec<u64>>>()
                    .ok_or_else(|| "no such row".to_string())?;
                let ids = rows.iter().map(|&row| i64::from(row)).collect();
                let snapshot = store.snapshot_at(ids, versions);
                let missing = snapshot.missing();
                Ok::<_, String>((snapshot, missing))
            })
            .map_err(PyIndexError::new_err)?;
        let missing_rows: Vec<u32> = missing.iter().map(|&position| rows[position]).collect();
        let records = self.objects(py, missing_rows.iter().copied())?;
        let snapshot = Bound::new(py, PySnapshot { store, snapshot })?;
        PyTuple::new(
            py,
            [
                snapshot.into_any(),
                missing.into_pyobject(py)?.into_any(),
                records.into_any(),
                missing_rows.into_pyobject(py)?.into_any(),
            ],
        )
    }
}

#[pymethods]
impl PyView {
    fn __len__(&self) -> usize {
        self.view.len()
    }

    /// The records for which every condition holds, ordered by key; None where a value a condition
    /// reads is not exactly its column's kind. A condition is `(column, op, is_column, operand)`.
    /// With `row_store`, the answer is `(snapshot, missing, records, rows)`: a `rows.Snapshot` of the
    /// rows in `row_store` for the selected records, the positions still to fill, their records and
    /// their rows in the store.
    #[pyo3(signature = (conditions, row_store=None))]
    fn query<'py>(
        &self,
        py: Python<'py>,
        conditions: &Bound<'py, PyList>,
        row_store: Option<&Bound<'py, PyRowStore>>,
    ) -> PyResult<Option<Bound<'py, PyAny>>> {
        match self.rows(py, conditions)? {
            Some(rows) => Ok(Some(self.answer(py, rows, row_store)?)),
            None => Ok(None),
        }
    }

    /// `query`'s answer for the rows `ids` (int64), in order.
    #[pyo3(signature = (ids, row_store=None))]
    fn records<'py>(
        &self,
        py: Python<'py>,
        ids: PyBuffer<i64>,
        row_store: Option<&Bound<'py, PyRowStore>>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let rows = ids_of(py, ids)?
            .into_iter()
            .map(|id| u32::try_from(id).map_err(|_| PyIndexError::new_err("no such row")))
            .collect::<PyResult<_>>()?;
        self.answer(py, rows, row_store)
    }

    /// `(rows, records)` of the rows whose record changed since the last call on this store.
    fn changes<'py>(&self, py: Python<'py>) -> PyResult<(Vec<u32>, Bound<'py, PyList>)> {
        let (store, view) = (&self.store, &self.view);
        let rows = py.detach(|| store.changes(view));
        let records = self.objects(py, rows.iter().copied())?;
        Ok((rows, records))
    }
}

pub fn module(py: Python<'_>) -> PyResult<Bound<'_, PyModule>> {
    // SAFETY: the GIL is held; this imports the datetime C API that `value` reads with.
    unsafe { ffi::PyDateTime_IMPORT() };
    let module = PyModule::new(py, "store")?;
    module.add_class::<PyStore>()?;
    module.add_class::<PyView>()?;
    module.add("INT", INT)?;
    module.add("FLOAT", FLOAT)?;
    module.add("STR", STR)?;
    module.add("BOOL", BOOL)?;
    module.add("TIMESTAMP", TIMESTAMP)?;
    module.add("DATE", DATE)?;
    module.add("TIME", TIME)?;
    module.add("ENUM", ENUM)?;
    Ok(module)
}
