//! Fixed listing-stats request and report semantics. This module has no access
//! to credentials, environment, files or transport. The existing managed HTTP
//! caller remains responsible for holding the key and sending the one request.

use std::fmt::Write as _;

use crate::hook_env_stamp::dumps;
use crate::pyjson::{self, PyVal};

pub(crate) const RESPONSE_LIMIT: usize = 64 * 1024;
pub(crate) const TIMEOUT_SECONDS: u64 = 20;
pub(crate) const MAX_RENDER_BYTES: usize = 2 * 1024 * 1024;
const KEYS_URL: &str = "https://hol.org/guard/plugins";
const MISSING_KEY: &str = "Set HOL_API_KEY to a stats key. Create one under Stats in your terminal at https://hol.org/guard/plugins";
const UNAVAILABLE: &str = "The stats could not be downloaded from HOL.";
const TOO_LARGE: &str = "The stats from HOL were larger than expected.";
const INVALID_JSON: &str = "The stats from HOL were not valid JSON.";
const WRONG_SHAPE: &str =
    "The stats from HOL were not in the expected shape. Run: hol-guard update";

/// Matches urllib.parse.quote(slug, safe=""): a slug is one URL component.
pub(crate) fn endpoint(slug: &str, has_key: bool) -> Result<String, &'static str> {
    if !has_key {
        return Err(MISSING_KEY);
    }
    let mut url = String::from("https://hol.org/api/v1/guard/plugins/");
    for byte in slug.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            url.push(char::from(byte));
        } else {
            let _ = write!(url, "%{byte:02X}");
        }
    }
    url.push_str("/stats");
    Ok(url)
}

pub(crate) enum Reply<'a> {
    Body(&'a [u8]),
    Refused(u16),
    Unavailable,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ReportError {
    Message(String),
    OutputLimit,
    PythonCompatibility,
}

impl From<String> for ReportError {
    fn from(message: String) -> Self {
        Self::Message(message)
    }
}

pub(crate) fn report(slug: &str, reply: Reply<'_>, json: bool) -> Result<String, ReportError> {
    let bytes = match reply {
        Reply::Refused(status) => {
            return Err(match status {
                400 => "Use a HOL listing slug such as owner/plugin.".to_owned(),
                401 => format!("HOL did not accept the key in HOL_API_KEY. It may have been revoked. Create a new one under Stats in your terminal at {KEYS_URL}"),
                403 => format!("The key's account does not own {slug} on HOL."),
                _ => format!("HOL could not answer right now (HTTP {status}). Try again shortly."),
            }.into());
        }
        Reply::Unavailable => return Err(UNAVAILABLE.to_owned().into()),
        Reply::Body(bytes) if bytes.len() > RESPONSE_LIMIT => {
            return Err(TOO_LARGE.to_owned().into());
        }
        Reply::Body(bytes) => bytes,
    };
    let body = decode_json_bytes(bytes)?;
    let parsed = pyjson::parse_escaping_lone_surrogates(&body).map_err(|error| match error {
        pyjson::JsonFailure::Unrepresentable => ReportError::PythonCompatibility,
        _ => ReportError::Message(INVALID_JSON.to_owned()),
    })?;
    if parsed.get("apiVersion").and_then(PyVal::as_str) != Some("v1") {
        return Err(WRONG_SHAPE.to_owned().into());
    }
    let mut rendered = String::new();
    if json {
        pretty_json(&parsed, 0, &mut rendered)?;
        push_text_line(&mut rendered, "")?;
    } else {
        render_stats(&parsed, &mut rendered)?;
    }
    Ok(rendered)
}

/// json.loads(bytes) detects UTF-8 (optionally BOM), UTF-16 and UTF-32.
fn decode_json_bytes(bytes: &[u8]) -> Result<String, ReportError> {
    match bytes {
        [0, 0, 0xfe, 0xff, rest @ ..] => decode_wide(rest, 4, false),
        [0xff, 0xfe, 0, 0, rest @ ..] => decode_wide(rest, 4, true),
        [0xfe, 0xff, rest @ ..] => decode_wide(rest, 2, false),
        [0xff, 0xfe, rest @ ..] => decode_wide(rest, 2, true),
        [0xef, 0xbb, 0xbf, rest @ ..] => decode_utf8(rest),
        [0, 0, _, _, ..] => decode_wide(bytes, 4, false),
        [0, _, _, _, ..] | [0, _] => decode_wide(bytes, 2, false),
        [_, 0, 0, 0, ..] => decode_wide(bytes, 4, true),
        [_, 0, _, _, ..] | [_, 0] => decode_wide(bytes, 2, true),
        _ => decode_utf8(bytes),
    }
}

fn decode_utf8(bytes: &[u8]) -> Result<String, ReportError> {
    std::str::from_utf8(bytes).map(str::to_owned).map_err(|_| {
        // Python decodes JSON response bytes with surrogatepass. Hand it only
        // this known representation boundary and let it validate the full bytes.
        if bytes.windows(3).any(|unit| {
            unit[0] == 0xed && (0xa0..=0xbf).contains(&unit[1]) && (0x80..=0xbf).contains(&unit[2])
        }) {
            ReportError::PythonCompatibility
        } else {
            ReportError::Message(INVALID_JSON.to_owned())
        }
    })
}

fn decode_wide(bytes: &[u8], width: usize, little: bool) -> Result<String, ReportError> {
    if !bytes.len().is_multiple_of(width) {
        return Err(INVALID_JSON.to_owned().into());
    }
    if width == 2 {
        let units = bytes.chunks_exact(2).map(|c| {
            let pair = [c[0], c[1]];
            if little {
                u16::from_le_bytes(pair)
            } else {
                u16::from_be_bytes(pair)
            }
        });
        char::decode_utf16(units)
            .collect::<Result<String, _>>()
            .map_err(|_| ReportError::PythonCompatibility)
    } else {
        bytes
            .chunks_exact(4)
            .map(|c| {
                let word = [c[0], c[1], c[2], c[3]];
                let unit = if little {
                    u32::from_le_bytes(word)
                } else {
                    u32::from_be_bytes(word)
                };
                if (0xd800..=0xdfff).contains(&unit) {
                    return Err(ReportError::PythonCompatibility);
                }
                char::from_u32(unit).ok_or_else(|| INVALID_JSON.to_owned().into())
            })
            .collect()
    }
}

fn pretty_json(value: &PyVal, depth: usize, out: &mut String) -> Result<(), ReportError> {
    if out.len() >= MAX_RENDER_BYTES {
        return Err(ReportError::OutputLimit);
    }
    let indent = |out: &mut String, level| {
        out.push('\n');
        out.extend(std::iter::repeat_n(' ', level * 2));
    };
    match value {
        PyVal::Dict(entries) if !entries.is_empty() => {
            let mut sorted: Vec<_> = entries.iter().collect();
            sorted.sort_by(|(left, _), (right, _)| {
                pyjson::escaped_code_points(left).cmp(pyjson::escaped_code_points(right))
            });
            out.push('{');
            for (index, (key, item)) in sorted.into_iter().enumerate() {
                if index != 0 {
                    out.push(',');
                }
                indent(out, depth + 1);
                out.push_str(&crate::codex_live_operation::ascii_literal(key));
                out.push_str(": ");
                pretty_json(item, depth + 1, out)?;
            }
            indent(out, depth);
            out.push('}');
        }
        PyVal::List(items) if !items.is_empty() => {
            out.push('[');
            for (index, item) in items.iter().enumerate() {
                if index != 0 {
                    out.push(',');
                }
                indent(out, depth + 1);
                pretty_json(item, depth + 1, out)?;
            }
            indent(out, depth);
            out.push(']');
        }
        PyVal::Str(text) => out.push_str(&crate::codex_live_operation::ascii_literal(text)),
        _ => dumps(value, true, false, out),
    }
    Ok(())
}

fn python_str(value: Option<&PyVal>) -> Result<String, ReportError> {
    let Some(value) = value else {
        return Ok("None".to_owned());
    };
    if let PyVal::Str(text) = value {
        return pyjson::escaped_code_points(text)
            .map(|code| char::from_u32(code).ok_or(ReportError::PythonCompatibility))
            .collect();
    }
    if matches!(value, PyVal::Dict(_) | PyVal::List(_)) && !ascii_repr(value) {
        // CPython's nested repr distinguishes printable Unicode categories.
        // The shared native repr helper only promises the ASCII projection.
        return Err(ReportError::PythonCompatibility);
    }
    Ok(crate::claude_hook_bridge_render::py_str(value))
}

fn ascii_repr(value: &PyVal) -> bool {
    match value {
        PyVal::Str(value) => value.is_ascii(),
        PyVal::List(values) => values.iter().all(ascii_repr),
        PyVal::Dict(entries) => entries
            .iter()
            .all(|(key, value)| key.is_ascii() && ascii_repr(value)),
        _ => true,
    }
}

fn push_text_line(out: &mut String, line: &str) -> Result<(), ReportError> {
    if out.len() + line.len() + 1 >= MAX_RENDER_BYTES {
        return Err(ReportError::OutputLimit);
    }
    out.push_str(line);
    out.push('\n');
    Ok(())
}

fn marked_count(value: Option<&PyVal>, fallback: impl FnOnce() -> String) -> String {
    let Some(PyVal::Int(digits)) = value else {
        return fallback();
    };
    let (sign, number) = digits
        .strip_prefix('-')
        .map_or(("", digits.as_str()), |n| ("-", n));
    let mut grouped = String::from(sign);
    for (index, character) in number.char_indices() {
        if index != 0 && (number.len() - index).is_multiple_of(3) {
            grouped.push(',');
        }
        grouped.push(character);
    }
    grouped
}

fn get<'a>(parent: Option<&'a PyVal>, field: &str) -> Option<&'a PyVal> {
    parent.and_then(|value| value.get(field))
}

fn render_stats(stats: &PyVal, out: &mut String) -> Result<(), ReportError> {
    let mut line = |text: &str| push_text_line(out, text);
    let listing = stats.get("listing");
    let window = get(listing, "window");
    let date = |field| match get(window, field).filter(|v| v.truthy()) {
        Some(value) => Ok(python_str(Some(value))?
            .chars()
            .take(10)
            .collect::<String>()),
        None => Ok::<String, ReportError>(String::new()),
    };
    let days = match get(window, "days") {
        Some(value) => python_str(Some(value))?,
        None => "28".to_owned(),
    };
    line(&python_str(stats.get("plugin"))?)?;
    line("")?;
    line(&format!(
        "Listing, last {days} days ({} to {} UTC)",
        date("from")?,
        date("to")?
    ))?;
    if get(listing, "measured").is_some_and(PyVal::truthy) {
        for (field, prefix) in [
            ("views", "  views            "),
            ("uniqueVisitors", "  unique visitors  "),
            ("installClicks", "  install clicks   "),
        ] {
            line(&format!(
                "{prefix}{}",
                marked_count(get(listing, field), || "not measured".to_owned())
            ))?;
        }
    } else {
        line("  not measured yet")?;
    }
    line("")?;
    let installs = stats
        .get("attestedInstalls")
        .filter(|value| value.as_dict().is_some());
    let Some(installs) = installs else {
        return line("Attested installs: none reported yet");
    };
    let minimum = python_str(installs.get("minMachines"))?;
    let week = python_str(installs.get("week"))?;
    let count = |value| marked_count(value, || format!("under {minimum}"));
    line(&format!(
        "Attested installs, week {week} (counts under {minimum} machines are withheld)"
    ))?;
    line(&format!(
        "  machines         {}",
        count(installs.get("machines"))
    ))?;
    if let Some(via_guard) = installs.get("viaGuard") {
        line(&format!("  via hol-guard    {}", count(Some(via_guard))))?;
    }
    for cell in installs
        .get("byRuntime")
        .and_then(PyVal::as_list)
        .unwrap_or_default()
    {
        if cell.as_dict().is_some() {
            let runtime = python_str(cell.get("runtime"))?;
            line(&format!("  {runtime:<16} {}", count(cell.get("machines"))))?;
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "plugin_stats_report_tests.rs"]
mod tests;
