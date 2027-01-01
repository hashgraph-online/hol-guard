//! Pure validation for one operator-selected HTTP discovery exchange.
//! DNS, endpoint authorization, HTTPS transport, deadlines and status handling
//! remain in the existing host; this module never opens a connection.
use super::{frames::integer, parse_frames, DiscoveryPages, Value};
use std::collections::BTreeSet;
const MAX_CAPTURE: usize = 256 * 1024;

fn notification(message: &Value) -> bool {
    let Some(method) = message.get("method").and_then(Value::as_str) else {
        return false;
    };
    !method
        .trim_matches(|c: char| c.is_whitespace() || matches!(c, '\u{001c}'..='\u{001f}'))
        .is_empty()
        && message.get("id").is_none()
        && message.get("result").is_none()
        && message.get("error").is_none()
        && message.get("params").is_none_or(Value::is_object)
}
pub fn inspect_reply(
    version: &str,
    request_id: i64,
    method: &str,
    body: &[u8],
) -> Option<Option<BTreeSet<String>>> {
    if method == "notifications/initialized" {
        return Some(None);
    }
    let march = version == "2025-03-26" && method.ends_with("/list");
    let first = body
        .iter()
        .find(|&&b| !matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c))?;
    if *first != b'{' && !(march && *first == b'[') {
        return None;
    }
    let mut messages = parse_frames(body, false, march).ok()?;
    if march {
        messages.retain(|m| !notification(m));
    }
    let [reply] = messages.as_slice() else {
        return None;
    };
    if !reply
        .get("id")
        .is_some_and(|v| integer(v) && v.as_i64() == Some(request_id))
        || reply.get("method").is_some()
        || reply.get("error").is_some()
        || !reply["result"].is_object()
    {
        return None;
    }
    if request_id != 1 {
        return Some(None);
    }
    let result = &reply["result"];
    if super::summary::VERSIONS[1..].contains(&version) && result["protocolVersion"] != version {
        return None;
    }
    let caps = result.get("capabilities")?.as_object()?;
    Some(Some(
        ["tools", "prompts", "resources"]
            .into_iter()
            .filter(|f| caps.contains_key(*f))
            .map(str::to_owned)
            .collect(),
    ))
}
pub fn append_response(transcript: &mut Vec<u8>, body: &[u8]) -> Option<()> {
    if transcript.len().checked_add(body.len())?.checked_add(1)? > MAX_CAPTURE {
        return None;
    }
    transcript.extend_from_slice(body);
    transcript.push(b'\n');
    Some(())
}
pub fn complete_http(
    page: &mut DiscoveryPages,
    transcript: &[u8],
    version: &str,
    advertised: &BTreeSet<String>,
    mut analyze: impl FnMut(&[Value]) -> bool,
) -> Option<BTreeSet<String>> {
    let messages = parse_frames(
        transcript,
        super::summary::VERSIONS[1..].contains(&version),
        false,
    )
    .ok()?;
    let complete = page.completed_fields(&messages);
    if complete.contains("tools") {
        let replies = super::pages::responses(&messages);
        let tools = page.request_ids()["tools"]
            .iter()
            .map(|i| replies.get(i)?.get("result")?.get("tools")?.as_array())
            .collect::<Option<Vec<_>>>()?
            .into_iter()
            .flatten()
            .cloned()
            .collect::<Vec<_>>();
        if !analyze(&tools) {
            return None;
        }
    }
    (&complete == advertised).then_some(complete)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn synthetic_http_exchange_parity() {
        let rows: Vec<Value> = crate::scanner_mcp_discovery::test_oracle(include_bytes!(
            "../../hol-mcp-http-oracle.json.gz"
        ));
        for row in rows {
            let version = row["protocol"].as_str().unwrap();
            let mut page = DiscoveryPages::new(version, "3.63.0");
            let mut transcript = Vec::new();
            let mut advertised = BTreeSet::new();
            let mut refused = false;
            let mut outgoing = super::super::probe_input(version, "3.63.0");
            let mut responses = row["exchanges"].as_array().unwrap().iter();
            for _ in 0..5 {
                for frame in outgoing.lines() {
                    let request: Value = serde_json::from_str(frame).unwrap();
                    let method = request["method"].as_str().unwrap();
                    if let Some(field) = method.strip_suffix("/list") {
                        if !advertised.contains(field) {
                            continue;
                        }
                    }
                    let Some(exchange) = responses.next() else {
                        refused = true;
                        break;
                    };
                    assert_eq!(
                        frame,
                        exchange["request"].as_str().unwrap(),
                        "{}",
                        row["variant"]
                    );
                    assert_eq!(
                        MAX_CAPTURE - transcript.len() - 1,
                        exchange["limit"].as_u64().unwrap() as usize
                    );
                    if method == "notifications/initialized" {
                        continue;
                    }
                    let body = exchange["body"].as_str().unwrap().as_bytes();
                    match inspect_reply(version, request["id"].as_i64().unwrap(), method, body) {
                        Some(fields) => {
                            if let Some(fields) = fields {
                                advertised = fields;
                            }
                        }
                        None => {
                            refused = true;
                            break;
                        }
                    }
                    if append_response(&mut transcript, body).is_none() {
                        refused = true;
                        break;
                    }
                }
                if refused {
                    break;
                }
                let (new, done) = page.advance(&transcript);
                if page.export_state()["sent"]
                    .as_array()
                    .is_none_or(|ids| ids.len() == 1)
                {
                    refused = true;
                    break;
                }
                let ids = page.request_ids();
                for field in ["skills", "tasks"] {
                    if ids.contains_key(field) {
                        advertised.insert(field.to_owned());
                    }
                }
                if done || new.is_empty() {
                    break;
                }
                outgoing = new;
            }
            let actual = if refused {
                None
            } else {
                // The historical fixtures include one invalid tool schema;
                // full schema analysis is separately tested by the host callback.
                complete_http(&mut page, &transcript, version, &advertised, |tools| {
                    tools
                        .iter()
                        .all(|t| t["inputSchema"]["properties"]["x"]["type"] != "invalid")
                })
            };
            if row["status"] == "ok" {
                assert_eq!(serde_json::json!(actual.unwrap()), row["result"], "{row}");
            } else {
                assert!(actual.is_none(), "{row}");
            }
        }
    }
}
