//! The discovery wire contracts and the plain-text, time and identifier
//! checks the placement projector shares between them.
//!
//! `guard.extensions.discovery.v1` names only `command.` and `mcp.`
//! extensions, and an unknown namespace fails the whole snapshot.
//! `guard.extensions.discovery.v2` also names `browser.` and `provider.`
//! extensions; a placement whose namespace is well formed but unknown is
//! still fully validated and counted, then left out of the projection, so a
//! newer Cloud catalog never blanks an older client. A malformed identifier
//! fails the snapshot under either contract.

use serde_json::{Map, Value};

pub const DISCOVERY_PROJECT_REQUEST_SCHEMA_V2: &str = "guard-discovery-project-request.v2";
pub const DISCOVERY_SNAPSHOT_SCHEMA_V2: &str = "guard.extensions.discovery.v2";

/// One snapshot contract: the schema it names and the extension namespaces
/// it renders.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Contract {
    pub(super) snapshot_schema: &'static str,
    namespaces: &'static [&'static str],
    /// Whether a well-formed unknown namespace is dropped rather than
    /// failing the snapshot.
    drop_unknown: bool,
}

pub(super) const CONTRACT_V1: Contract = Contract {
    snapshot_schema: super::DISCOVERY_SNAPSHOT_SCHEMA,
    namespaces: &["command", "mcp"],
    drop_unknown: false,
};

pub(super) const CONTRACT_V2: Contract = Contract {
    snapshot_schema: DISCOVERY_SNAPSHOT_SCHEMA_V2,
    namespaces: &["command", "mcp", "browser", "provider"],
    drop_unknown: true,
};

/// The contract a projector request schema selects.
pub(super) fn contract_for(request_schema: &str) -> Option<Contract> {
    match request_schema {
        super::DISCOVERY_PROJECT_REQUEST_SCHEMA => Some(CONTRACT_V1),
        DISCOVERY_PROJECT_REQUEST_SCHEMA_V2 => Some(CONTRACT_V2),
        _ => None,
    }
}

impl Contract {
    /// `Some(true)` for a renderable extension id, `Some(false)` for a
    /// well-formed id this contract drops, `None` for an id that fails the
    /// snapshot.
    pub(super) fn admits(self, extension_id: &str) -> Option<bool> {
        let namespace = extension_namespace(extension_id)?;
        if self.namespaces.contains(&namespace) {
            Some(true)
        } else if self.drop_unknown {
            Some(false)
        } else {
            None
        }
    }

    /// Whether the projection keeps a placement naming `extension_id`.
    pub(super) fn renders(self, extension_id: &str) -> bool {
        self.admits(extension_id) == Some(true)
    }
}

/// The namespace of a well-formed extension id: a lowercase namespace of at
/// most 32 characters, a dot, then 3 to 132 lowercase characters, digits,
/// dots, underscores or hyphens starting with a letter or digit.
pub(super) fn extension_namespace(value: &str) -> Option<&str> {
    let (namespace, rest) = value.split_once('.')?;
    let mut head = namespace.chars();
    let namespace_ok = head.next().is_some_and(|c| c.is_ascii_lowercase())
        && namespace.len() <= 32
        && head.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
    if !namespace_ok {
        return None;
    }
    let mut chars = rest.chars();
    match chars.next() {
        Some(first) if first.is_ascii_lowercase() || first.is_ascii_digit() => {}
        _ => return None,
    }
    let allowed =
        |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-');
    (rest.len() >= 3 && rest.len() <= 132 && rest.chars().all(allowed)).then_some(namespace)
}

/// Strict UTC ISO-8601 parser for the Cloud wire format
/// (`YYYY-MM-DDTHH:MM:SS[.fff]Z`). Returns epoch milliseconds.
pub(super) fn parse_utc_iso_ms(value: &str) -> Option<i64> {
    let bytes = value.as_bytes();
    if bytes.len() != 20 && bytes.len() != 24 {
        return None;
    }
    if bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes[10] != b'T'
        || bytes[13] != b':'
        || bytes[16] != b':'
        || bytes[bytes.len() - 1] != b'Z'
    {
        return None;
    }
    let digits_at = |range: std::ops::Range<usize>| -> Option<[u8; 4]> {
        let mut out = [0u8; 4];
        for (index, position) in range.enumerate() {
            let byte = bytes.get(position).copied()?;
            if !byte.is_ascii_digit() {
                return None;
            }
            out[index] = byte;
        }
        Some(out)
    };
    let year = digits_at(0..4)?;
    let month = digits_at(5..7)?;
    let day = digits_at(8..10)?;
    let hour = digits_at(11..13)?;
    let minute = digits_at(14..16)?;
    let second = digits_at(17..19)?;
    let millis = if bytes.len() == 24 {
        if bytes[19] != b'.' {
            return None;
        }
        digits_at(20..23)?
    } else {
        [b'0'; 4]
    };
    let number = |group: [u8; 4], len: usize| -> i64 {
        let mut value: i64 = 0;
        for byte in group.iter().take(len.max(1)) {
            value = value * 10 + i64::from(byte - b'0');
        }
        value
    };
    let year = number(year, 4);
    let month = number(month, 2);
    let day = number(day, 2);
    let hour = number(hour, 2);
    let minute = number(minute, 2);
    let second = number(second, 2);
    let millisecond = if bytes.len() == 24 {
        number(millis, 3)
    } else {
        0
    };
    let valid_month = (1..=12).contains(&month);
    let valid_day = (1..=31).contains(&day);
    if !valid_month || !valid_day || hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    // Days-from-civil (Howard Hinnant's algorithm), valid for the supported
    // Gregorian range; leap-day validity is checked against the month.
    let is_leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let days_in_month = [
        31,
        if is_leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    let month_index = usize::try_from(month - 1).ok()?;
    if day > days_in_month[month_index] {
        return None;
    }
    let years = if month <= 2 { year - 1 } else { year };
    let era = if years >= 0 { years } else { years - 399 } / 400;
    let year_of_era = years - era * 400;
    let day_of_year = (153 * (if month > 2 { month - 3 } else { month + 9 }) + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    let days = era * 146_097 + day_of_era - 719_468;
    Some(((days * 24 + hour) * 60 * 60 + minute * 60 + second) * 1000 + millisecond)
}

pub(super) fn json_depth(value: &Value) -> usize {
    match value {
        Value::Object(map) => 1 + map.values().map(json_depth).max().unwrap_or(0),
        Value::Array(items) => 1 + items.iter().map(json_depth).max().unwrap_or(0),
        _ => 1,
    }
}

pub(super) fn is_uuid_like(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() == 36
        && bytes.iter().enumerate().all(|(index, byte)| match index {
            8 | 13 | 18 | 23 => *byte == b'-',
            _ => byte.is_ascii_hexdigit(),
        })
}

/// Plain-text bound shared by creative fields and creative versions: no
/// C0/C1 controls, no bidi/format marks, no line/paragraph separators, and
/// no markup-significant code points. Mirrors the Cloud contract's stricter
/// creative class (see cloud portal discovery contracts).
pub(super) fn is_safe_text(value: &str) -> bool {
    value.chars().all(|c| {
        !matches!(c,
            '\u{0000}'..='\u{001f}'
                | '\u{007f}'..='\u{009f}'
                | '\u{200b}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}'
                | '\u{2066}'..='\u{2069}'
                | '<'
                | '>')
    })
}

pub(super) fn field_str<'a>(object: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
    object.get(key).and_then(Value::as_str)
}
