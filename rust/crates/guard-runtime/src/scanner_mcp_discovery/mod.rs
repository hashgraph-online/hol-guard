//! Private port of passive MCP discovery metadata checks. No process, file or network IO.
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

fn sha(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

const DISCOVERY: [&str; 3] = ["tools", "resources", "prompts"];
fn object(value: Option<&Value>) -> bool {
    value.is_none_or(Value::is_object)
}
fn boolean(value: Option<&Value>) -> bool {
    value.is_none_or(Value::is_boolean)
}
fn text(value: Option<&Value>) -> bool {
    value.is_none_or(Value::is_string)
}
fn nonempty(value: Option<&Value>) -> bool {
    value.and_then(Value::as_str).is_some_and(|s| {
        !s.trim_matches(|c: char| c.is_whitespace() || matches!(c, '\u{001c}'..='\u{001f}'))
            .is_empty()
    })
}
fn named(value: &Value) -> bool {
    value.as_object().is_some_and(|map| {
        nonempty(map.get("name")) && text(map.get("title")) && text(map.get("description"))
    })
}

/// Nonnegative decimal magnitude as significant digits and count of integer digits.
/// Exact lexical arithmetic avoids underflow/rounding at advertised bounds.
fn decimal(value: &Value) -> Option<(String, i64)> {
    let raw = value.as_number()?.to_string();
    let (negative, body) = raw
        .strip_prefix('-')
        .map_or((false, raw.as_str()), |v| (true, v));
    let (mantissa, exponent) = body.split_once(['e', 'E']).unwrap_or((body, "0"));
    let exp = exponent.parse::<i64>().unwrap_or_else(|_| {
        if exponent.starts_with('-') {
            i64::MIN
        } else {
            i64::MAX
        }
    });
    let (whole, fraction) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    let digits = format!("{whole}{fraction}");
    let leading = digits.bytes().take_while(|b| *b == b'0').count();
    if leading == digits.len() {
        return Some(("0".to_owned(), 1));
    }
    if negative {
        return None;
    }
    let integer_digits = (whole.len() as i64)
        .saturating_add(exp)
        .saturating_sub(leading as i64);
    Some((digits[leading..].to_owned(), integer_digits))
}
fn at_most(value: &Value, limit: &str, inclusive: bool) -> bool {
    let Some((digits, integer_digits)) = decimal(value) else {
        return false;
    };
    if digits == "0" {
        return true;
    }
    let bound_digits = limit.len() as i64;
    if integer_digits < bound_digits {
        return true;
    }
    if integer_digits > bound_digits {
        return false;
    }
    for (a, b) in digits
        .bytes()
        .chain(std::iter::repeat(b'0'))
        .zip(limit.bytes().chain(std::iter::repeat(b'0')))
        .take(digits.len().max(limit.len()))
    {
        if a < b {
            return true;
        }
        if a > b {
            return false;
        }
    }
    inclusive
}
fn annotations(value: Option<&Value>) -> bool {
    let Some(value) = value else {
        return true;
    };
    let Some(map) = value.as_object() else {
        return false;
    };
    map.get("priority").is_none_or(|v| at_most(v, "1", true))
        && map.get("audience").is_none_or(|v| {
            v.as_array().is_some_and(|a| {
                a.iter()
                    .all(|v| matches!(v.as_str(), Some("user" | "assistant")))
            })
        })
        && text(map.get("lastModified"))
}
pub fn list_metadata(field: &str, items: &[Value]) -> bool {
    items.iter().all(|item| {
        let Some(map) = item.as_object() else {
            return false;
        };
        if !named(item) || !object(map.get("_meta")) {
            return false;
        }
        if field == "resources" {
            nonempty(map.get("uri"))
                && text(map.get("mimeType"))
                && map.get("size").is_none_or(|v| decimal(v).is_some())
                && annotations(map.get("annotations"))
        } else {
            let Some(args) = map.get("arguments") else {
                return true;
            };
            let Some(args) = args.as_array() else {
                return false;
            };
            let mut names = std::collections::BTreeSet::new();
            args.iter().all(|arg| {
                named(arg)
                    && boolean(arg.get("required"))
                    && names.insert(arg["name"].as_str().unwrap())
            })
        }
    })
}
pub fn list_cache(result: &Value) -> bool {
    result
        .get("ttlMs")
        .is_some_and(|v| at_most(v, "9007199254740992", false))
        && matches!(
            result.get("cacheScope").and_then(Value::as_str),
            Some("public" | "private")
        )
}
pub fn server_capabilities(caps: &Value, modern: bool) -> bool {
    let Some(map) = caps.as_object() else {
        return false;
    };
    for name in DISCOVERY.into_iter().chain(["logging", "completions"]) {
        let Some(v) = map.get(name) else {
            continue;
        };
        let Some(v) = v.as_object() else {
            return false;
        };
        if DISCOVERY.contains(&name) && !boolean(v.get("listChanged")) {
            return false;
        }
        if name == "resources" && !boolean(v.get("subscribe")) {
            return false;
        }
    }
    for field in ["experimental", "extensions"] {
        if field == "extensions" && !modern {
            continue;
        }
        if let Some(v) = map.get(field) {
            if !v
                .as_object()
                .is_some_and(|m| m.values().all(Value::is_object))
            {
                return false;
            }
        }
    }
    if modern {
        return true;
    }
    let Some(tasks) = map.get("tasks") else {
        return true;
    };
    let Some(tasks) = tasks.as_object() else {
        return false;
    };
    if !object(tasks.get("list")) || !object(tasks.get("cancel")) {
        return false;
    }
    let mut chain: &Map<String, Value> = tasks;
    for name in ["requests", "tools", "call"] {
        let Some(v) = chain.get(name) else {
            return true;
        };
        let Some(v) = v.as_object() else {
            return false;
        };
        chain = v;
    }
    true
}
mod contracts;
mod disposable;
pub(crate) use disposable::answer as disposable_answer;
mod final_wire;
mod http;
mod http_wire;
pub use http::{append_response, complete_http, inspect_reply};
pub(crate) use http_wire::http_answer;
mod projection;
mod session_wire;
pub use final_wire::final_answer;
pub use session_wire::{session_answer, MAX_REQUEST};
mod container_parse;
mod frames;
pub(crate) use frames::diagnostic as frame_diagnostic;
mod pages;
mod skill;
mod skill_session;
use contracts::tool_inventory;
pub use pages::{probe_input, DiscoveryPages};
use skill::{cache_hint, has_manifest};
mod summary;
pub use frames::{parse_frames, ParseFailure};
mod task;
pub use summary::trace_summary;
#[cfg(test)]
use task::task_timestamp;
use task::valid_task;

#[cfg(test)]
fn test_oracle<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> T {
    use std::io::Read;
    // Every historical fixture is synthetic. Keep the large repetitive
    // frames compressed in the repository, and bound decoded test data.
    const LIMIT: usize = 2 * 1024 * 1024;
    let mut decoded = Vec::new();
    flate2::read::GzDecoder::new(bytes)
        .take((LIMIT + 1) as u64)
        .read_to_end(&mut decoded)
        .expect("historical MCP fixture");
    assert!(decoded.len() <= LIMIT);
    serde_json::from_slice(&decoded).expect("valid historical MCP fixture JSON")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn historical_metadata_vectors() {
        let rows: Vec<Value> = crate::scanner_mcp_discovery::test_oracle(include_bytes!(
            "../../hol-mcp-discovery-oracle.json.gz"
        ));
        let mut count = 0;
        for row in rows {
            let request = &row["request"];
            let actual = match row["op"].as_str().unwrap() {
                "capability" => Value::Bool(server_capabilities(
                    &request["capabilities"],
                    request["modern"].as_bool().unwrap(),
                )),
                "list_metadata" => Value::Bool(list_metadata(
                    request["field"].as_str().unwrap(),
                    request["items"].as_array().unwrap(),
                )),
                "numeric_metadata" => {
                    let number: Value = serde_json::from_str(request.as_str().unwrap()).unwrap();
                    let priority = serde_json::json!({"name":"synthetic-resource","uri":"docs:synthetic","annotations":{"priority":number.clone()}});
                    let size = serde_json::json!({"name":"synthetic-resource","uri":"docs:synthetic","size":number.clone()});
                    serde_json::json!({"priority":list_metadata("resources",&[priority]),"size":list_metadata("resources",&[size]),"cache":list_cache(&serde_json::json!({"ttlMs":number,"cacheScope":"private"}))})
                }
                "task_duration" => {
                    let ttl: Value = serde_json::from_str(request.as_str().unwrap()).unwrap();
                    Value::Bool(valid_task(&serde_json::json!({
                        "taskId":"example-task","status":"working",
                        "createdAt":"2026-01-01T12:00:00Z","lastUpdatedAt":"2026-01-01T12:00:01Z",
                        "ttl":ttl,"pollInterval":0
                    })))
                }
                "timestamp" => Value::Bool(task_timestamp(request)),
                _ => continue,
            };
            assert_eq!(actual, row["result"], "{}", row);
            count += 1;
        }
        assert_eq!(count, 225);
    }
}

#[cfg(test)]
mod retired_deep_tests;
#[cfg(test)]
mod retired_direct_tests;
