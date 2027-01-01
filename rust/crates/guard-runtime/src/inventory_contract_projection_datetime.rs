//! CPython-compatible ISO input shapes for inventory display timestamps.
//! Not shared with approval expiry or any authority decision.
use chrono::{Datelike, Duration, NaiveDate, Weekday};

fn digits(chars: &[char], start: usize, count: usize) -> Option<u32> {
    let mut value = 0;
    for ch in chars.get(start..start.checked_add(count)?)? {
        if !ch.is_ascii_digit() {
            return None;
        }
        value = value * 10 + ch.to_digit(10)?;
    }
    Some(value)
}

// The extended ISO week forms have an ambiguous separator if it is
// itself a digit or hyphen. Match fromisoformat's longest-prefix rule.
fn date_end(chars: &[char]) -> Option<usize> {
    let len = chars.len();
    if len < 7 {
        return None;
    }
    if len == 7 {
        return Some(7);
    }
    match (chars[4], chars[5]) {
        ('-', 'W') => {
            if chars.get(8) == Some(&'-') {
                if len == 9 {
                    return None;
                }
                if chars.get(10).is_some_and(char::is_ascii_digit) {
                    return Some(8);
                }
                Some(10)
            } else {
                Some(8)
            }
        }
        ('-', _) => Some(10),
        ('W', _) => {
            let mut idx = 7;
            while chars.get(idx).is_some_and(char::is_ascii_digit) {
                idx += 1;
            }
            Some(if idx < 9 {
                idx
            } else if idx.is_multiple_of(2) {
                7
            } else {
                8
            })
        }
        _ => Some(8),
    }
}

fn date(chars: &[char]) -> Option<NaiveDate> {
    let year = i32::try_from(digits(chars, 0, 4)?).ok()?;
    if !(1..=9999).contains(&year) {
        return None;
    }
    let dashed = chars.get(4) == Some(&'-');
    let start = if dashed { 5 } else { 4 };
    if chars.get(start) == Some(&'W') {
        let week = digits(chars, start + 1, 2)?;
        let pos = start + 3;
        let weekday = if pos == chars.len() {
            1
        } else {
            if (chars.get(pos) == Some(&'-')) != dashed {
                return None;
            }
            let pos = pos + usize::from(dashed);
            if chars.len() != pos + 1 {
                return None;
            }
            digits(chars, pos, 1)?
        };
        let weekday = match weekday {
            1 => Weekday::Mon,
            2 => Weekday::Tue,
            3 => Weekday::Wed,
            4 => Weekday::Thu,
            5 => Weekday::Fri,
            6 => Weekday::Sat,
            7 => Weekday::Sun,
            _ => return None,
        };
        NaiveDate::from_isoywd_opt(year, week, weekday)
    } else {
        let month = digits(chars, start, 2)?;
        let pos = start + 2;
        if (chars.get(pos) == Some(&'-')) != dashed {
            return None;
        }
        let pos = pos + usize::from(dashed);
        if chars.len() != pos + 2 {
            return None;
        }
        NaiveDate::from_ymd_opt(year, month, digits(chars, pos, 2)?)
    }
}

fn time(bytes: &[u8], end: usize) -> Option<([u32; 4], bool)> {
    let mut values = [0; 4];
    let mut pos = 0usize;
    let mut separated = true;
    // The C parser reports whether an unconsumed byte is present. For
    // the clock preceding a timezone it accepts this positive status;
    // for the final component it does not. Keep those cases distinct.
    let byte = |pos: usize| bytes.get(pos).copied().unwrap_or(0);
    let mut complete = None;
    for (index, value) in values[..3].iter_mut().enumerate() {
        *value = byte_digits(bytes, pos, 2)?;
        pos += 2;
        let next = byte(pos);
        pos += 1;
        if index == 0 {
            separated = next == b':';
        }
        if pos >= end {
            complete = Some(next != 0);
            break;
        }
        if separated && next == b':' {
            continue;
        }
        if matches!(next, b'.' | b',') {
            break;
        }
        if separated {
            return None;
        }
        pos -= 1;
    }
    if let Some(rest) = complete {
        return Some((values, rest));
    }
    let remaining = end.checked_sub(pos)?;
    if remaining == 0 {
        return None;
    }
    let count = remaining.min(6);
    values[3] = byte_digits(bytes, pos, count)? * 10u32.pow((6 - count) as u32);
    pos += count;
    while byte(pos).is_ascii_digit() {
        pos += 1;
    }
    Some((values, byte(pos) != 0))
}

fn byte_digits(bytes: &[u8], start: usize, count: usize) -> Option<u32> {
    bytes
        .get(start..start.checked_add(count)?)?
        .iter()
        .try_fold(0u32, |value, byte| {
            byte.is_ascii_digit()
                .then(|| value * 10 + u32::from(*byte - b'0'))
        })
}

/// Return None on syntax/range errors, so the caller leaves the exact
/// original string untouched, including case, whitespace and separators.
pub(super) fn normalize(raw: &str, mapped: bool) -> Option<String> {
    let normalized = raw.replace('Z', "+00:00");
    let mut chars: Vec<char> = normalized.chars().collect();
    if mapped {
        // Only the first possible date/time separator may be a lone
        // surrogate. Any other surrogate would make UTF-8 encoding fail.
        let mut replaced = false;
        for (index, character) in chars.iter_mut().enumerate() {
            if crate::pyjson::in_surrogate_plane(*character) {
                if replaced || ![7, 8, 10].contains(&index) {
                    return None;
                }
                *character = 'T';
                replaced = true;
            }
        }
    }
    let end = date_end(&chars)?;
    let date = date(chars.get(..end)?)?;
    if !(1..=9999).contains(&date.year()) {
        return None;
    }
    let suffix = if chars.len() == end {
        &[][..]
    } else {
        // A single arbitrary Unicode scalar (including mapped surrogate)
        // separates the date and time. The rest must be ASCII grammar.
        chars.get(end + 1..)?
    };
    let (clock, offset) = if chars.len() == end {
        ([0; 4], 0)
    } else {
        let suffix: String = suffix.iter().collect();
        let bytes = suffix.as_bytes();
        let tz = bytes.iter().position(|ch| matches!(*ch, b'+' | b'-'));
        let (clock, rest) = time(bytes, tz.unwrap_or(bytes.len()))?;
        let offset = if let Some(tz) = tz {
            let zone_bytes = &bytes[tz + 1..];
            let (zone, rest) = time(zone_bytes, zone_bytes.len())?;
            if rest {
                return None;
            }
            let whole = i64::from(zone[0]) * 3600 + i64::from(zone[1]) * 60 + i64::from(zone[2]);
            // CPython normalizes the offset components and ignores a
            // fraction on a zero whole-second offset.
            let micros = if whole == 0 {
                0
            } else {
                whole * 1_000_000 + i64::from(zone[3])
            };
            if micros >= 86_400_000_000 {
                return None;
            }
            if bytes[tz] == b'-' {
                -micros
            } else {
                micros
            }
        } else {
            if rest {
                return None;
            }
            0
        };
        (clock, offset)
    };
    let timestamp = date
        .and_hms_micro_opt(clock[0], clock[1], clock[2], clock[3])?
        .checked_sub_signed(Duration::microseconds(offset))?;
    if !(1..=9999).contains(&timestamp.year()) {
        return None;
    }
    let mut result = timestamp.format("%Y-%m-%dT%H:%M:%S").to_string();
    let fraction = timestamp.and_utc().timestamp_subsec_micros();
    if fraction != 0 {
        result.push_str(&format!(".{fraction:06}"));
    }
    result.push('Z');
    Some(result)
}
