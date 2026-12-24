//! Reads the plain columns of a batch of records into Arrow buffers, in one pass over the records.
//!
//! A pydantic model's fields are read from its `__dict__`. Those of any other record, a dataclass,
//! `csp.Struct` or `msgspec.Struct`, are read as attributes, as Python reads them.
//!
//! `csp_gateway/utils/struct/psp.py` builds the same columns with pyarrow where this module is not
//! built, and whenever `extract` returns None, which it does for any value that is not exactly its
//! column's Python type.

use std::os::raw::c_int;
use std::ptr;

use csp_gateway::time::{days_from_civil, micros_from_civil};
use csp_gateway::{Column, Kind};
use pyo3::exceptions::{PyAttributeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyFrozenSet, PyList, PySet, PyString, PyTuple};
use pyo3::{ffi, intern};

const FLOAT64: u8 = 0;
const INT64: u8 = 1;
const BOOL: u8 = 2;
const STRING: u8 = 3;
const ENUM: u8 = 4;
const TIMESTAMP: u8 = 5;
const DATE: u8 = 6;

/// The largest whole number a float holds exactly. One beyond it is left for pyarrow to refuse or round.
const MAX_EXACT_FLOAT: u64 = 1 << 53;

/// One column to read, as `psp.py` describes it: `(name, kind, check_unset, members, names)`.
struct Spec<'py> {
    name: Bound<'py, PyString>,
    kind: u8,
    /// Whether a value is a null unless the record's `__pydantic_fields_set__` has the field.
    check_unset: bool,
    /// The members of an enum column, and the name each is written as.
    members: Vec<Bound<'py, PyAny>>,
    names: Vec<String>,
}

impl<'py> Spec<'py> {
    fn read(spec: &Bound<'py, PyAny>) -> PyResult<Self> {
        let (name, kind, check_unset, members, names): (
            Bound<'py, PyString>,
            u8,
            bool,
            Vec<Bound<'py, PyAny>>,
            Vec<String>,
        ) = spec.extract()?;
        if kind > DATE || members.len() != names.len() {
            return Err(PyValueError::new_err("invalid column"));
        }
        Ok(Spec {
            name,
            kind,
            check_unset,
            members,
            names,
        })
    }

    fn column(&self, rows: usize) -> Column {
        let kind = match self.kind {
            FLOAT64 => Kind::Float64,
            INT64 | TIMESTAMP => Kind::Int64,
            DATE => Kind::Int32,
            BOOL => Kind::Bool,
            _ => Kind::Text,
        };
        Column::new(kind, rows)
    }
}

/// Microseconds from the epoch to a datetime, or None for anything but an exact `datetime` with a fixed offset.
/// A naive datetime is taken as UTC, as pyarrow takes it.
///
/// # Safety
/// `value` is a live object, and the GIL is held.
unsafe fn timestamp_micros(py: Python<'_>, value: *mut ffi::PyObject) -> PyResult<Option<i64>> {
    if ffi::PyDateTime_CheckExact(value) == 0 {
        return Ok(None);
    }
    let mut offset = 0;
    let tzinfo = ffi::PyDateTime_DATE_GET_TZINFO(value);
    if tzinfo != ffi::Py_None() && tzinfo != ffi::PyDateTime_TimeZone_UTC() {
        // Held across `utcoffset`, which runs Python that could drop the record's own reference.
        let held = Bound::from_borrowed_ptr(py, value);
        let delta = held.call_method0(intern!(py, "utcoffset"))?;
        if ffi::PyDelta_CheckExact(delta.as_ptr()) == 0 {
            return Ok(None);
        }
        let delta = delta.as_ptr();
        offset = (i64::from(ffi::PyDateTime_DELTA_GET_DAYS(delta)) * 86_400
            + i64::from(ffi::PyDateTime_DELTA_GET_SECONDS(delta)))
            * 1_000_000
            + i64::from(ffi::PyDateTime_DELTA_GET_MICROSECONDS(delta));
    }
    let micros = micros_from_civil(
        ffi::PyDateTime_GET_YEAR(value),
        ffi::PyDateTime_GET_MONTH(value) as u32,
        ffi::PyDateTime_GET_DAY(value) as u32,
        ffi::PyDateTime_DATE_GET_HOUR(value) as u32,
        ffi::PyDateTime_DATE_GET_MINUTE(value) as u32,
        ffi::PyDateTime_DATE_GET_SECOND(value) as u32,
        ffi::PyDateTime_DATE_GET_MICROSECOND(value) as u32,
    );
    Ok(Some(micros - offset))
}

/// Writes one cell. `false` where `value` is not exactly the column's type, which leaves the batch to pyarrow.
///
/// # Safety
/// `value` is a live object that is not None, and the GIL is held.
unsafe fn write_cell(
    py: Python<'_>,
    spec: &Spec,
    column: &mut Column,
    row: usize,
    value: *mut ffi::PyObject,
) -> PyResult<bool> {
    Ok(match spec.kind {
        FLOAT64 => {
            if ffi::PyFloat_Check(value) != 0 {
                column.set_f64(row, ffi::PyFloat_AS_DOUBLE(value));
            } else if ffi::PyLong_CheckExact(value) != 0 {
                // A whole number in a float field, which nothing but a validating model turns into a float.
                let mut overflow: c_int = 0;
                let number = ffi::PyLong_AsLongLongAndOverflow(value, &mut overflow);
                if overflow != 0 || number.unsigned_abs() > MAX_EXACT_FLOAT {
                    return Ok(false);
                }
                column.set_f64(row, number as f64);
            } else {
                return Ok(false);
            }
            true
        }
        INT64 => {
            if ffi::PyLong_CheckExact(value) == 0 {
                return Ok(false);
            }
            let mut overflow: c_int = 0;
            let number = ffi::PyLong_AsLongLongAndOverflow(value, &mut overflow);
            if overflow != 0 {
                return Ok(false);
            }
            column.set_i64(row, number);
            true
        }
        BOOL => {
            if value == ffi::Py_True() {
                column.set_bool(row, true);
            } else if value != ffi::Py_False() {
                return Ok(false);
            }
            true
        }
        STRING => {
            if ffi::PyUnicode_CheckExact(value) == 0 {
                return Ok(false);
            }
            let mut len: ffi::Py_ssize_t = 0;
            let text = ffi::PyUnicode_AsUTF8AndSize(value, &mut len);
            if text.is_null() {
                // Not encodable, which pyarrow reports.
                ffi::PyErr_Clear();
                return Ok(false);
            }
            column.push_text(std::slice::from_raw_parts(text.cast::<u8>(), len as usize))
        }
        TIMESTAMP => match timestamp_micros(py, value)? {
            Some(micros) => {
                column.set_i64(row, micros);
                true
            }
            None => false,
        },
        DATE => {
            if ffi::PyDate_CheckExact(value) == 0 {
                return Ok(false);
            }
            let days = days_from_civil(
                ffi::PyDateTime_GET_YEAR(value),
                ffi::PyDateTime_GET_MONTH(value) as u32,
                ffi::PyDateTime_GET_DAY(value) as u32,
            );
            column.set_i32(row, days as i32);
            true
        }
        _ => match spec
            .members
            .iter()
            .position(|member| member.as_ptr() == value)
        {
            Some(member) => column.push_text(spec.names[member].as_bytes()),
            None => false,
        },
    })
}

/// Writes the cell of one column from a field's value, where null is the field missing and None alike, and
/// ends its row. `Ok(false)` leaves the batch to pyarrow.
///
/// # Safety
/// `value` is null or a live object, and the GIL is held.
unsafe fn write_field(
    py: Python<'_>,
    spec: &Spec,
    column: &mut Column,
    row: usize,
    value: *mut ffi::PyObject,
) -> PyResult<bool> {
    let written = if value.is_null() || value == ffi::Py_None() {
        column.set_null(row);
        true
    } else {
        write_cell(py, spec, column, row, value)?
    };
    if column.kind() == Kind::Text {
        column.end_text(row);
    }
    Ok(written)
}

/// Reads one record into every column from its attributes. A field with no attribute is a null, as one a
/// `csp.Struct` leaves unset is. `Ok(false)` leaves the batch to pyarrow, as a dict among the records does.
fn read_attributes<'py>(
    specs: &[Spec<'py>],
    columns: &mut [Column],
    row: usize,
    record: &Bound<'py, PyAny>,
) -> PyResult<bool> {
    let py = record.py();
    // SAFETY: `record` is a live object and the GIL is held.
    if unsafe { ffi::PyDict_Check(record.as_ptr()) } != 0 {
        // A dict's fields are its items, which pyarrow is given.
        return Ok(false);
    }
    for (spec, column) in specs.iter().zip(columns.iter_mut()) {
        let value = if record.is_none() {
            None
        } else {
            // SAFETY: `record` is a live object and the GIL is held; the result is a new reference or null.
            let value = unsafe {
                Bound::from_owned_ptr_or_opt(
                    py,
                    ffi::PyObject_GetAttr(record.as_ptr(), spec.name.as_ptr()),
                )
            };
            if value.is_none() {
                let error = PyErr::fetch(py);
                if !error.is_instance_of::<PyAttributeError>(py) {
                    return Err(error);
                }
            }
            value
        };
        // SAFETY: the GIL is held, and `value` is held until its cell is written.
        let pointer = value
            .as_ref()
            .map_or(ptr::null_mut(), |value| value.as_ptr());
        if !unsafe { write_field(py, spec, column, row, pointer)? } {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Reads one record into every column. `Ok(false)` leaves the batch to pyarrow.
fn read_record<'py>(
    specs: &[Spec<'py>],
    columns: &mut [Column],
    row: usize,
    record: &Bound<'py, PyAny>,
    check_unset: bool,
) -> PyResult<bool> {
    let py = record.py();
    let mut values = None;
    let mut fields_set = None;
    if !record.is_none() {
        // SAFETY: `record` is a live object and the GIL is held; the result is a new reference or null.
        let dict = unsafe {
            Bound::from_owned_ptr_or_opt(
                py,
                ffi::PyObject_GenericGetDict(record.as_ptr(), ptr::null_mut()),
            )
        };
        let Some(dict) = dict else {
            // Not an object that keeps its fields in a `__dict__`.
            drop(PyErr::take(py));
            return Ok(false);
        };
        if check_unset {
            let set = record.getattr(intern!(py, "__pydantic_fields_set__"))?;
            if !(set.is_instance_of::<PySet>() || set.is_instance_of::<PyFrozenSet>()) {
                return Ok(false);
            }
            fields_set = Some(set);
        }
        values = Some(dict);
    }
    for (spec, column) in specs.iter().zip(columns.iter_mut()) {
        let mut value = ptr::null_mut();
        if let Some(values) = &values {
            // SAFETY: the GIL is held, and `values` keeps the borrowed value alive: `write_cell` holds it where it runs Python.
            unsafe {
                value = ffi::PyDict_GetItemWithError(values.as_ptr(), spec.name.as_ptr());
                if value.is_null() {
                    // A missing field is an error where the attribute is read, too.
                    return match PyErr::take(py) {
                        Some(error) => Err(error),
                        None => Ok(false),
                    };
                }
                if value != ffi::Py_None() && spec.check_unset {
                    if let Some(fields_set) = &fields_set {
                        match ffi::PySet_Contains(fields_set.as_ptr(), spec.name.as_ptr()) {
                            0 => value = ffi::Py_None(),
                            1 => {}
                            _ => return Err(PyErr::fetch(py)),
                        }
                    }
                }
            }
        }
        // SAFETY: as above.
        if !unsafe { write_field(py, spec, column, row, value)? } {
            return Ok(false);
        }
    }
    Ok(true)
}

type Buffers<'py> = (
    Option<Bound<'py, PyBytes>>,
    Bound<'py, PyBytes>,
    Option<Bound<'py, PyBytes>>,
    usize,
);

/// The Arrow buffers of the plain columns of a list of records, as `(validity, data, text, null_count)` per
/// column, or None where pyarrow has to build them.
///
/// With `attributes`, each field is read as an attribute of the record and not from its `__dict__`: so
/// that a property is run, a record with no `__dict__` is read, and none is made for a record to keep.
#[pyfunction]
#[pyo3(signature = (records, columns, attributes = false))]
fn extract<'py>(
    py: Python<'py>,
    records: &Bound<'py, PyList>,
    columns: &Bound<'py, PyTuple>,
    attributes: bool,
) -> PyResult<Option<Bound<'py, PyList>>> {
    let rows = records.len();
    let specs = columns
        .iter()
        .map(|spec| Spec::read(&spec))
        .collect::<PyResult<Vec<_>>>()?;
    let mut out: Vec<Column> = specs.iter().map(|spec| spec.column(rows)).collect();
    let check_unset = specs.iter().any(|spec| spec.check_unset);
    for row in 0..rows {
        // Reading a record can run Python (its fields set, an attribute, a `utcoffset`) that changes `records`.
        if records.len() != rows {
            return Ok(None);
        }
        let record = records.get_item(row)?;
        let read = if attributes {
            read_attributes(&specs, &mut out, row, &record)?
        } else {
            read_record(&specs, &mut out, row, &record, check_unset)?
        };
        if !read {
            return Ok(None);
        }
    }
    let buffers = out.iter().map(|column| -> Buffers<'py> {
        (
            column.validity().map(|bytes| PyBytes::new(py, bytes)),
            PyBytes::new(py, column.data()),
            column.text().map(|bytes| PyBytes::new(py, bytes)),
            column.nulls(),
        )
    });
    PyList::new(py, buffers).map(Some)
}

pub fn module(py: Python<'_>) -> PyResult<Bound<'_, PyModule>> {
    // SAFETY: the GIL is held; this loads the C API the datetime accessors above read through.
    unsafe { ffi::PyDateTime_IMPORT() };
    let module = PyModule::new(py, "psp")?;
    module.add_function(wrap_pyfunction!(extract, &module)?)?;
    module.add("FLOAT64", FLOAT64)?;
    module.add("INT64", INT64)?;
    module.add("BOOL", BOOL)?;
    module.add("STRING", STRING)?;
    module.add("ENUM", ENUM)?;
    module.add("TIMESTAMP", TIMESTAMP)?;
    module.add("DATE", DATE)?;
    Ok(module)
}
