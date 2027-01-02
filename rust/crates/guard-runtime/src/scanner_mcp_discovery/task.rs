//! Task metadata validation only; never requests task results.
use super::{decimal, nonempty, text};
use chrono::{NaiveDate, Weekday};
use serde_json::Value;

fn number(input: &str, len: usize) -> Option<u32> {
    (input.len() == len && input.bytes().all(|b| b.is_ascii_digit()))
        .then(|| input.parse().ok())
        .flatten()
}
fn valid_date(input: &str) -> bool {
    if !input.is_ascii() || input.len() < 7 {
        return false;
    }
    let Some(year) = number(&input[..4], 4).filter(|y| *y > 0) else {
        return false;
    };
    let year = year as i32;
    // Python accepts the basic and extended ISO week-date forms as well.
    let rest = &input[4..];
    if let Some(week) = rest.strip_prefix("-W").or_else(|| rest.strip_prefix('W')) {
        if week.len() < 2 {
            return false;
        }
        let Some(week_no) = number(&week[..2], 2) else {
            return false;
        };
        let weekday = match (&week[2..], rest.starts_with('-')) {
            ("", _) => Some(1),
            (suffix, true) => suffix.strip_prefix('-').and_then(|v| number(v, 1)),
            (suffix, false) => number(suffix, 1),
        };
        let Some(day) = weekday.and_then(|d| match d {
            1 => Some(Weekday::Mon),
            2 => Some(Weekday::Tue),
            3 => Some(Weekday::Wed),
            4 => Some(Weekday::Thu),
            5 => Some(Weekday::Fri),
            6 => Some(Weekday::Sat),
            7 => Some(Weekday::Sun),
            _ => None,
        }) else {
            return false;
        };
        return NaiveDate::from_isoywd_opt(year, week_no, day)
            .is_some_and(|d| chrono::Datelike::year(&d) <= 9999);
    }
    let parts = match rest.len() {
        4 => Some((&rest[..2], &rest[2..])),
        6 if rest.as_bytes()[0] == b'-' && rest.as_bytes()[3] == b'-' => {
            Some((&rest[1..3], &rest[4..]))
        }
        _ => None,
    };
    let Some((month, day)) = parts else {
        return false;
    };
    number(month, 2)
        .zip(number(day, 2))
        .and_then(|(m, d)| NaiveDate::from_ymd_opt(year, m, d))
        .is_some()
}
fn valid_clock(input: &str) -> bool {
    let (base, fraction) = input
        .split_once(['.', ','])
        .map_or((input, None), |(a, b)| (a, Some(b)));
    if fraction.is_some_and(|f| !f.bytes().all(|b| b.is_ascii_digit())) || !base.is_ascii() {
        return false;
    }
    let (hours, minutes, seconds) = match base.len() {
        2 => (base, "00", "00"),
        4 => (&base[..2], &base[2..], "00"),
        5 if base.as_bytes()[2] == b':' => (&base[..2], &base[3..], "00"),
        6 => (&base[..2], &base[2..4], &base[4..]),
        8 if base.as_bytes()[2] == b':' && base.as_bytes()[5] == b':' => {
            (&base[..2], &base[3..5], &base[6..])
        }
        _ => return false,
    };
    number(hours, 2).is_some_and(|n| n < 24)
        && number(minutes, 2).is_some_and(|n| n < 60)
        && number(seconds, 2).is_some_and(|n| n < 60)
}

pub fn task_timestamp(value: &Value) -> bool {
    let Some((date, time)) = value.as_str().and_then(|s| s.split_once('T')) else {
        return false;
    };
    if !valid_date(date) || !time.is_ascii() {
        return false;
    }
    if let Some(clock) = time.strip_suffix('Z') {
        return valid_clock(clock);
    }
    let Some(pos) = time.find(['+', '-']) else {
        return false;
    };
    let offset = &time[pos + 1..];
    let (hours, minutes) = match offset.len() {
        2 => (offset, "00"),
        4 => (&offset[..2], &offset[2..]),
        5 if offset.as_bytes()[2] == b':' => (&offset[..2], &offset[3..]),
        _ => return false,
    };
    valid_clock(&time[..pos])
        && number(hours, 2).is_some_and(|n| n < 24)
        && number(minutes, 2).is_some_and(|n| n < 60)
}
fn duration(value: &Value) -> bool {
    let Some((digits, integer_digits)) = decimal(value) else {
        return false;
    };
    if digits == "0" {
        return true;
    }
    if integer_digits <= 0 {
        return false;
    }
    if integer_digits >= digits.len() as i64 {
        return true;
    }
    digits.as_bytes()[integer_digits as usize..]
        .iter()
        .all(|b| *b == b'0')
}
pub fn valid_task(value: &Value) -> bool {
    let Some(map) = value.as_object() else {
        return false;
    };
    nonempty(map.get("taskId"))
        && matches!(
            map.get("status").and_then(Value::as_str),
            Some("working" | "input_required" | "completed" | "failed" | "cancelled")
        )
        && text(map.get("statusMessage"))
        && ["createdAt", "lastUpdatedAt"]
            .iter()
            .all(|key| map.get(*key).is_some_and(task_timestamp))
        && map.get("ttl").is_some_and(|v| v.is_null() || duration(v))
        && map.get("pollInterval").is_none_or(duration)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn compares_timestamp_grammar() {
        let rows: Vec<(String, bool)> = crate::scanner_mcp_discovery::test_oracle(include_bytes!(
            "../../hol-mcp-timestamps.json.gz"
        ));
        for (stamp, expected) in rows {
            assert_eq!(
                task_timestamp(&Value::String(stamp.clone())),
                expected,
                "{stamp}"
            );
        }
    }
}
