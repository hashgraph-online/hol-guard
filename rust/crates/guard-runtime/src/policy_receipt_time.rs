//! Clock parsing for historical receipt explanations only.

use chrono::{Datelike, NaiveDate, SecondsFormat, TimeDelta, Weekday};
use serde_json::Value;

const MICROS_PER_SEC: u32 = 1_000_000;

/// Preserve the modern legacy reader's ISO forms independently of which
/// Python version launches the native runtime. Python 3.10 accepted fewer
/// forms, but stored receipts may have been written on another version.
/// Missing or malformed input keeps the existing replay clock fallback.
pub(super) fn canonical_receipt_time(value: &Value) -> Option<String> {
    let raw = value.as_str()?;
    let (date, end) = date_prefix(raw)?;
    let time = raw.get(end..)?;
    // The old Z-to-+00:00 substitution also accepted a date followed
    // immediately by Z. No whole-string copy is needed for either form.
    let utc = if time.is_empty() || time == "Z" {
        date.and_hms_opt(0, 0, 0)?
    } else {
        // Python's ISO parser accepts one Unicode scalar as the separator.
        let separator = time.chars().next()?;
        if separator == 'Z' {
            return None;
        }
        let time = time.get(separator.len_utf8()..)?;
        let zone_start = time.find(['+', '-', 'Z']).unwrap_or(time.len());
        let (wall, zone) = time.split_at(zone_start);
        let (hour, minute, second, fraction) = clock(wall)?;
        let time = date.and_hms_micro_opt(hour, minute, second, fraction)?;
        time.checked_sub_signed(TimeDelta::microseconds(offset(zone)?))?
    };
    // Python's legacy astimezone conversion cannot represent years outside
    // its datetime range, even if the local timestamp's year was in range.
    (1..=9999)
        .contains(&utc.year())
        .then(|| utc.and_utc().to_rfc3339_opts(SecondsFormat::Secs, true))
}

fn date_prefix(stamp: &str) -> Option<(NaiveDate, usize)> {
    let bytes = stamp.as_bytes();
    let year = decimal(bytes.get(..4)?)?.try_into().ok()?;
    if year == 0 {
        return None;
    }
    let extended = bytes.get(4) == Some(&b'-');
    let first = if extended { 5 } else { 4 };
    if bytes.get(first) == Some(&b'W') {
        let week = decimal(bytes.get(first + 1..first + 3)?)?;
        let end = first + 3;
        let day_index = end + usize::from(extended);
        let explicit_day = if extended {
            // A hyphen with two following digits starts the clock
            // (W42-12:34); a single digit names a weekday (W42-1T12:34).
            bytes.get(end) == Some(&b'-')
                && !bytes.get(day_index + 1).is_some_and(u8::is_ascii_digit)
        } else {
            // With a digit as the separator, count the leading digits:
            // clock fields come in pairs, so an odd run (other than a
            // lone weekday) leaves no digit for the weekday itself.
            let digits = bytes[end..]
                .iter()
                .take_while(|byte| byte.is_ascii_digit())
                .count();
            digits == 1 || (digits >= 2 && digits % 2 == 0)
        };
        let (day, end) = match bytes.get(day_index).copied() {
            Some(day) if explicit_day && day.is_ascii_digit() => {
                (weekday(day.checked_sub(b'0')?)?, day_index + 1)
            }
            _ => (Weekday::Mon, end),
        };
        return Some((NaiveDate::from_isoywd_opt(year, week, day)?, end));
    }
    let month = decimal(bytes.get(first..first + 2)?)?;
    let day_start = first + if extended { 3 } else { 2 };
    if extended && bytes.get(day_start - 1) != Some(&b'-') {
        return None;
    }
    let end = day_start + 2;
    let day = decimal(bytes.get(day_start..end)?)?;
    Some((NaiveDate::from_ymd_opt(year, month, day)?, end))
}

fn weekday(value: u8) -> Option<Weekday> {
    [
        Weekday::Mon,
        Weekday::Tue,
        Weekday::Wed,
        Weekday::Thu,
        Weekday::Fri,
        Weekday::Sat,
        Weekday::Sun,
    ]
    .get(usize::from(value.checked_sub(1)?))
    .copied()
}

/// The same precision and punctuation apply to wall clocks and offsets.
/// Range checking intentionally happens afterwards: offsets may carry
/// overflowing minute/second components as long as their total is <24 hours.
fn clock(raw: &str) -> Option<(u32, u32, u32, u32)> {
    let pos = raw.find(['.', ',']).unwrap_or(raw.len());
    let (base, fraction) = raw.split_at(pos);
    let fraction = if fraction.is_empty() {
        0
    } else {
        let digits = fraction.as_bytes().get(1..)?;
        if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
            return None;
        }
        let n = digits.len().min(6);
        decimal(digits.get(..n)?)? * 10u32.pow(6 - u32::try_from(n).ok()?)
    };
    let (hour, minute, second) = match base.as_bytes() {
        [a, b] => ([*a, *b], *b"00", *b"00"),
        [a, b, c, d] | [a, b, b':', c, d] => ([*a, *b], [*c, *d], *b"00"),
        [a, b, c, d, e, f] | [a, b, b':', c, d, b':', e, f] => ([*a, *b], [*c, *d], [*e, *f]),
        _ => return None,
    };
    Some((
        decimal(&hour)?,
        decimal(&minute)?,
        decimal(&second)?,
        fraction,
    ))
}

fn offset(zone: &str) -> Option<i64> {
    if zone.is_empty() || zone == "Z" {
        return Some(0);
    }
    if !zone.starts_with(['+', '-']) {
        return None;
    }
    let (hour, minute, second, fraction) = clock(zone.get(1..)?)?;
    let seconds = hour * 3600 + minute * 60 + second;
    if seconds >= 24 * 3600 {
        return None;
    }
    // CPython interprets a zero-second timezone as UTC even when its
    // representation contains a fractional component.
    let micros = if seconds == 0 {
        0
    } else {
        i64::from(seconds) * i64::from(MICROS_PER_SEC) + i64::from(fraction)
    };
    Some(if zone.starts_with('-') {
        -micros
    } else {
        micros
    })
}

fn decimal(digits: &[u8]) -> Option<u32> {
    digits.iter().try_fold(0_u32, |n, digit| {
        if digit.is_ascii_digit() {
            n.checked_mul(10)?.checked_add(u32::from(*digit - b'0'))
        } else {
            None
        }
    })
}
