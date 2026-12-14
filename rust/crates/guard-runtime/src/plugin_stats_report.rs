//! Fixed listing-stats request and report semantics. This module has no access
//! to credentials, environment, files or transport. The existing managed HTTP
//! caller remains responsible for holding the key and sending the one request.

use std::fmt::Write as _;

use crate::hook_env_stamp::{dumps, write_string};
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
            return Err(TOO_LARGE.to_owned().into())
        }
        Reply::Body(bytes) => bytes,
    };
    let body = decode_json_bytes(bytes).ok_or_else(|| INVALID_JSON.to_owned())?;
    let parsed =
        pyjson::parse_mapping_lone_surrogates(&body).map_err(|_| INVALID_JSON.to_owned())?;
    if parsed.mapped && parsed.collision {
        return Err(INVALID_JSON.to_owned().into());
    }
    if parsed.value.get("apiVersion").and_then(PyVal::as_str) != Some("v1") {
        return Err(WRONG_SHAPE.to_owned().into());
    }
    let mut rendered = String::new();
    if json {
        pretty_json(&parsed.value, parsed.mapped, 0, &mut rendered)?;
    } else {
        rendered = render_stats(&parsed.value).join("\n");
        if parsed.mapped {
            rendered = crate::hook_env_stamp::backslash_surrogates(&rendered);
        }
    }
    rendered.push('\n');
    if rendered.len() >= MAX_RENDER_BYTES {
        return Err(ReportError::OutputLimit);
    }
    Ok(rendered)
}

/// json.loads(bytes) detects UTF-8 (optionally BOM), UTF-16 and UTF-32.
fn decode_json_bytes(bytes: &[u8]) -> Option<String> {
    match bytes {
        [0, 0, 0xfe, 0xff, rest @ ..] => decode_wide(rest, 4, false),
        [0xff, 0xfe, 0, 0, rest @ ..] => decode_wide(rest, 4, true),
        [0xfe, 0xff, rest @ ..] => decode_wide(rest, 2, false),
        [0xff, 0xfe, rest @ ..] => decode_wide(rest, 2, true),
        [0xef, 0xbb, 0xbf, rest @ ..] => std::str::from_utf8(rest).ok().map(str::to_owned),
        [0, 0, _, _, ..] => decode_wide(bytes, 4, false),
        [0, _, _, _, ..] | [0, _] => decode_wide(bytes, 2, false),
        [_, 0, 0, 0, ..] => decode_wide(bytes, 4, true),
        [_, 0, _, _, ..] | [_, 0] => decode_wide(bytes, 2, true),
        _ => std::str::from_utf8(bytes).ok().map(str::to_owned),
    }
}

fn decode_wide(bytes: &[u8], width: usize, little: bool) -> Option<String> {
    if !bytes.len().is_multiple_of(width) {
        return None;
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
            .ok()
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
                char::from_u32(unit)
            })
            .collect()
    }
}

fn mapped_code_points(key: &str) -> impl Iterator<Item = u32> + '_ {
    key.chars().map(|character| {
        if pyjson::in_surrogate_plane(character) {
            character as u32 - pyjson::SURROGATE_PLANE_BASE + 0xd800
        } else {
            character as u32
        }
    })
}

fn pretty_json(
    value: &PyVal,
    mapped: bool,
    depth: usize,
    out: &mut String,
) -> Result<(), ReportError> {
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
                if mapped {
                    mapped_code_points(left).cmp(mapped_code_points(right))
                } else {
                    left.cmp(right)
                }
            });
            out.push('{');
            for (index, (key, item)) in sorted.into_iter().enumerate() {
                if index != 0 {
                    out.push(',');
                }
                indent(out, depth + 1);
                write_string(key, true, mapped, out);
                out.push_str(": ");
                pretty_json(item, mapped, depth + 1, out)?;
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
                pretty_json(item, mapped, depth + 1, out)?;
            }
            indent(out, depth);
            out.push(']');
        }
        _ => dumps(value, true, mapped, out),
    }
    Ok(())
}

fn python_str(value: Option<&PyVal>) -> String {
    value.map_or_else(
        || "None".to_owned(),
        crate::claude_hook_bridge_render::py_str,
    )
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

fn render_stats(stats: &PyVal) -> Vec<String> {
    let listing = stats.get("listing");
    let window = get(listing, "window");
    let date = |field| {
        get(window, field)
            .filter(|v| v.truthy())
            .map_or_else(String::new, |v| {
                python_str(Some(v)).chars().take(10).collect()
            })
    };
    let days = get(window, "days").map_or_else(|| "28".to_owned(), |v| python_str(Some(v)));
    let mut lines = vec![
        python_str(stats.get("plugin")),
        String::new(),
        format!(
            "Listing, last {days} days ({} to {} UTC)",
            date("from"),
            date("to")
        ),
    ];
    if get(listing, "measured").is_some_and(PyVal::truthy) {
        for (field, prefix) in [
            ("views", "  views            "),
            ("uniqueVisitors", "  unique visitors  "),
            ("installClicks", "  install clicks   "),
        ] {
            lines.push(format!(
                "{prefix}{}",
                marked_count(get(listing, field), || "not measured".to_owned())
            ));
        }
    } else {
        lines.push("  not measured yet".to_owned());
    }
    lines.push(String::new());
    let installs = stats
        .get("attestedInstalls")
        .filter(|value| value.as_dict().is_some());
    let Some(installs) = installs else {
        lines.push("Attested installs: none reported yet".to_owned());
        return lines;
    };
    let minimum = python_str(installs.get("minMachines"));
    let week = python_str(installs.get("week"));
    let count = |value| marked_count(value, || format!("under {minimum}"));
    lines.push(format!(
        "Attested installs, week {week} (counts under {minimum} machines are withheld)"
    ));
    lines.push(format!(
        "  machines         {}",
        count(installs.get("machines"))
    ));
    if let Some(via_guard) = installs.get("viaGuard") {
        lines.push(format!("  via hol-guard    {}", count(Some(via_guard))));
    }
    for cell in installs
        .get("byRuntime")
        .and_then(PyVal::as_list)
        .unwrap_or_default()
    {
        if cell.as_dict().is_some() {
            let runtime = python_str(cell.get("runtime"));
            lines.push(format!("  {runtime:<16} {}", count(cell.get("machines"))));
        }
    }
    lines
}

#[cfg(test)]
#[path = "plugin_stats_report_tests.rs"]
mod tests;
