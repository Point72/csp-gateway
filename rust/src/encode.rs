//! JSON fragments written exactly as pydantic-core writes them.
//!
//! pydantic-core formats numbers and escapes strings with serde_json's compact formatter, and writes
//! temporal values through speedate's `Display`; this module calls the same code rather than
//! re-deriving it. `GatewayStruct`'s self-check in `csp_gateway/utils/struct/base.py` still compares
//! the output with the installed pydantic-core before using it, since that is what the bytes have to match.

use std::fmt::Display;
use std::io::Write;

use serde_json::ser::{CompactFormatter, Formatter};
pub use speedate::{Date, DateTime, Time};
use speedate::{DateTimeConfig, TimestampUnit};

/// How a non-finite float is written: pydantic's `ser_json_inf_nan`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InfNan {
    Null,
    Constants,
    Strings,
}

pub fn write_i64(out: &mut Vec<u8>, value: i64) {
    // Writing to a Vec cannot fail.
    let _ = CompactFormatter.write_i64(out, value);
}

pub fn write_f64(out: &mut Vec<u8>, value: f64, inf_nan: InfNan) {
    if value.is_finite() {
        let _ = CompactFormatter.write_f64(out, value);
        return;
    }
    let text: &[u8] = match (inf_nan, value.is_nan(), value.is_sign_positive()) {
        (InfNan::Null, ..) => b"null",
        (InfNan::Constants, true, _) => b"NaN",
        (InfNan::Constants, false, true) => b"Infinity",
        (InfNan::Constants, false, false) => b"-Infinity",
        (InfNan::Strings, true, _) => b"\"NaN\"",
        (InfNan::Strings, false, true) => b"\"Infinity\"",
        (InfNan::Strings, false, false) => b"\"-Infinity\"",
    };
    out.extend_from_slice(text);
}

/// A JSON string, escaped as serde_json escapes it: only `"`, `\` and control characters, never non-ASCII.
pub fn write_str(out: &mut Vec<u8>, value: &str) {
    let _ = serde_json::to_writer(&mut *out, value);
}

/// `value` as an object key, colon included.
pub fn key(value: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(value.len() + 3);
    write_str(&mut out, value);
    out.push(b':');
    out
}

/// A speedate date, time or datetime as a JSON string: ISO 8601, microseconds only where non-zero, then
/// `Z` or `±HH:MM` where it has an offset.
pub fn write_temporal(out: &mut Vec<u8>, value: impl Display) {
    let _ = write!(out, "\"{value}\"");
}

/// A timedelta's length in seconds, computed as pydantic-core computes it for `ser_json_timedelta="float"`.
pub fn timedelta_seconds(days: i64, seconds: i64, microseconds: i64) -> f64 {
    let days_seconds = 86_400 * days + seconds;
    match days_seconds.checked_mul(1_000_000) {
        Some(micros) => (micros + microseconds) as f64 / 1_000_000.0,
        None => days_seconds as f64 + microseconds as f64 / 1_000_000.0,
    }
}

/// The naive UTC time of a naive `datetime` read at `offset` microseconds east of UTC, or None outside years
/// 1 to 9999, where Python's `astimezone` raises.
pub fn to_utc(datetime: &DateTime, offset: i64) -> Option<DateTime> {
    let micros = datetime.timestamp() * 1_000_000 + i64::from(datetime.time.microsecond) - offset;
    let config = DateTimeConfig {
        timestamp_unit: TimestampUnit::Second,
        ..DateTimeConfig::default()
    };
    let utc = DateTime::from_timestamp_with_config(
        micros.div_euclid(1_000_000),
        micros.rem_euclid(1_000_000) as u32,
        &config,
    )
    .ok()?;
    (utc.date.year > 0).then_some(utc)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(write: impl FnOnce(&mut Vec<u8>)) -> String {
        let mut out = Vec::new();
        write(&mut out);
        String::from_utf8(out).unwrap()
    }

    fn datetime(
        year: u16,
        month: u8,
        day: u8,
        hour: u8,
        minute: u8,
        second: u8,
        microsecond: u32,
    ) -> DateTime {
        DateTime {
            date: Date { year, month, day },
            time: Time {
                hour,
                minute,
                second,
                microsecond,
                tz_offset: None,
            },
        }
    }

    #[test]
    fn test_floats() {
        // What pydantic-core 2.50 writes for each.
        for (value, expected) in [
            (1.0, "1.0"),
            (0.1, "0.1"),
            (-0.0, "-0.0"),
            (1e16, "1e+16"),
            (1e15, "1000000000000000.0"),
            (1e-7, "1e-7"),
            (2.5e-5, "0.000025"),
            (5e-324, "5e-324"),
            (f64::MAX, "1.7976931348623157e+308"),
            (12345678901234567890.0, "1.2345678901234567e+19"),
        ] {
            assert_eq!(text(|out| write_f64(out, value, InfNan::Null)), expected);
        }
        assert_eq!(text(|out| write_f64(out, f64::NAN, InfNan::Null)), "null");
        assert_eq!(
            text(|out| write_f64(out, f64::NEG_INFINITY, InfNan::Constants)),
            "-Infinity"
        );
        assert_eq!(
            text(|out| write_f64(out, f64::INFINITY, InfNan::Strings)),
            "\"Infinity\""
        );
        assert_eq!(
            text(|out| write_f64(out, f64::NAN, InfNan::Strings)),
            "\"NaN\""
        );
    }

    #[test]
    fn test_ints_and_strings() {
        assert_eq!(text(|out| write_i64(out, i64::MIN)), "-9223372036854775808");
        assert_eq!(
            text(|out| write_str(out, "a\"b\\c\u{0}\u{1f}\u{7f} é😀\n\t\u{8}\u{c}\r/")),
            "\"a\\\"b\\\\c\\u0000\\u001f\u{7f} é😀\\n\\t\\b\\f\\r/\""
        );
        assert_eq!(key("k"), b"\"k\":");
    }

    #[test]
    fn test_temporals() {
        let mut value = datetime(5, 1, 2, 3, 4, 5, 60);
        assert_eq!(
            text(|out| write_temporal(out, value)),
            "\"0005-01-02T03:04:05.000060\""
        );
        value.time.tz_offset = Some(0);
        assert_eq!(
            text(|out| write_temporal(out, value)),
            "\"0005-01-02T03:04:05.000060Z\""
        );
        // Seconds of an offset are dropped, as pydantic drops them.
        value.time.tz_offset = Some(-(5 * 3600 + 30 * 60 + 15));
        assert_eq!(
            text(|out| write_temporal(out, value)),
            "\"0005-01-02T03:04:05.000060-05:30\""
        );
        assert_eq!(
            text(|out| write_temporal(out, datetime(2026, 12, 4, 0, 0, 0, 0))),
            "\"2026-12-04T00:00:00\""
        );
        assert_eq!(
            text(|out| write_temporal(out, value.date)),
            "\"0005-01-02\""
        );
        assert_eq!(
            text(|out| write_temporal(out, datetime(1, 1, 1, 23, 59, 59, 999_999).time)),
            "\"23:59:59.999999\""
        );
    }

    #[test]
    fn test_timedelta_seconds() {
        assert_eq!(timedelta_seconds(-1, 0, 1), -86_399.999_999);
        assert_eq!(timedelta_seconds(0, 1, 500_000), 1.5);
        // Past i64 microseconds, the whole seconds and the fraction are added as floats.
        assert_eq!(
            timedelta_seconds(999_999_999, 0, 500_000),
            86_399_999_913_600.5
        );
    }

    #[test]
    fn test_to_utc() {
        let value = datetime(2020, 1, 1, 0, 30, 0, 7);
        assert_eq!(
            to_utc(&value, 3_600_000_000),
            Some(datetime(2019, 12, 31, 23, 30, 0, 7))
        );
        assert_eq!(
            to_utc(&value, -86_399_999_999),
            Some(datetime(2020, 1, 2, 0, 30, 0, 6))
        );
        assert_eq!(to_utc(&datetime(1, 1, 1, 0, 0, 0, 0), 1), None);
        assert_eq!(
            to_utc(&datetime(9999, 12, 31, 23, 59, 59, 999_999), -1),
            None
        );
        assert_eq!(
            to_utc(&datetime(2024, 2, 29, 12, 0, 0, 0), 0),
            Some(datetime(2024, 2, 29, 12, 0, 0, 0))
        );
    }
}
