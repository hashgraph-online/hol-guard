//! Private bounded analyzer callbacks over exact native-selected evidence.
use super::{
    contracts::callback_json,
    frames::valid_legacy,
    pages::{modern_handshake, responses, tool_schema, MODERN},
    projection::{project_from_capture, Analyzer, CaptureFacts},
    DiscoveryPages, Value,
};
use base64::Engine;
use serde::Deserialize;
use sha2::{Digest, Sha256};
const SCHEMA: &str = "guard.scanner-mcp-discovery-final.v1";
const MAX_CAPTURE: usize = 256 * 1024;
const MAX_STDERR: usize = 8 * 1024 * 1024;
const MAX_WIRE: usize = 2 * 1024 * 1024;
fn sha(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CaptureState {
    page: Value,
    captured_bytes: usize,
    captured_sha256: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Evidence {
    schema: String,
    state: CaptureState,
    capture_base64: String,
    attempted_modern: bool,
    server_name: String,
    returncode: i32,
    timed_out: bool,
    stderr_bytes: usize,
    stderr_sha256: String,
    origin: Option<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Verdict {
    evidence_sha256: String,
    analyzer: Option<String>,
    primary_matches: Option<bool>,
}
#[derive(Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
enum Request {
    Prepare {
        evidence: Evidence,
    },
    Finish {
        evidence: Evidence,
        verdict: Verdict,
    },
}
struct Prepared {
    page: DiscoveryPages,
    messages: Vec<Value>,
    stdout_size: usize,

    tools: Option<String>,
    primary: Option<(Vec<u8>, Value)>,
}
fn decode(value: &str, cap: usize) -> Option<Vec<u8>> {
    if value.len() > cap.div_ceil(3) * 4 {
        return None;
    }
    let out = base64::engine::general_purpose::STANDARD
        .decode(value)
        .ok()?;
    (out.len() <= cap).then_some(out)
}
fn prepare(e: &Evidence) -> Option<Prepared> {
    if e.schema != SCHEMA
        || e.server_name.len() > 65536
        || e.origin
            .as_ref()
            .is_some_and(|s| s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return None;
    }
    if e.stderr_bytes > MAX_STDERR
        || e.stderr_sha256.len() != 64
        || !e
            .stderr_sha256
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    let raw = decode(&e.capture_base64, MAX_CAPTURE)?;
    if e.state.captured_bytes > raw.len()
        || sha(&raw[..e.state.captured_bytes]) != e.state.captured_sha256
    {
        return None;
    }
    let mut page = DiscoveryPages::restore_state(e.state.page.clone())?;
    let messages = super::parse_frames(&raw, !e.attempted_modern, false).ok()?;
    let replies = responses(&messages);
    let init = replies
        .get(&1)
        .filter(|r| r.get("error").is_none())
        .and_then(|r| r.get("result"));
    let valid = init.is_some_and(|v| {
        if e.attempted_modern {
            modern_handshake(v)
        } else {
            valid_legacy(v)
        }
    });
    let tools = if valid && page.completed_fields(&messages).contains("tools") {
        let values = page.request_ids()["tools"]
            .iter()
            .filter_map(|id| replies.get(id))
            .filter_map(|r| r["result"]["tools"].as_array())
            .flatten()
            .cloned()
            .collect::<Vec<_>>();
        values
            .iter()
            .all(|v| tool_schema(v, e.attempted_modern))
            .then(|| callback_json(&Value::Array(values)))
    } else {
        None
    };
    let primary = if e.returncode == 0 && !e.timed_out {
        page.primary_callback(&messages)
    } else {
        None
    };
    Some(Prepared {
        page,
        messages,
        stdout_size: raw.len(),
        tools,
        primary,
    })
}
fn material(p: &Prepared, e: &Evidence) -> Option<Value> {
    Some(serde_json::json!({
        "state_sha256":sha(&serde_json::to_vec(&e.state.page).ok()?),
        "capture_sha256":sha(e.capture_base64.as_bytes()),
        "attempted_modern":e.attempted_modern,"server_name":e.server_name,"returncode":e.returncode,"timed_out":e.timed_out,
        "stderr_sha256":e.stderr_sha256,"stderr_bytes":e.stderr_bytes,"origin":e.origin,
        "tools_json":p.tools,
        "primary":p.primary.as_ref().map(|(bytes,expected)|serde_json::json!({
            "bytes_base64":base64::engine::general_purpose::STANDARD.encode(bytes),
            "expected_json":callback_json(expected)
        }))
    }))
}
pub fn final_answer(input: &[u8]) -> Option<Value> {
    if input.len() > MAX_WIRE {
        return None;
    }
    let request: Request = serde_json::from_slice(input).ok()?;
    let (operation, e, v) = match request {
        Request::Prepare { evidence } => ("prepare", evidence, None),
        Request::Finish { evidence, verdict } => ("finish", evidence, Some(verdict)),
    };
    let mut p = prepare(&e)?;
    let material = material(&p, &e)?;
    let digest = sha(&serde_json::to_vec(&material).ok()?);
    let body = if let Some(v) = v {
        if v.evidence_sha256 != digest
            || v.analyzer.is_some() != p.tools.is_some()
            || v.primary_matches.is_some() != p.primary.is_some()
        {
            return None;
        }
        let analyzer = match v.analyzer.as_deref() {
            None | Some("valid") => Analyzer::Valid,
            Some("invalid") => Analyzer::Invalid,
            Some("unavailable") => Analyzer::Unavailable,
            _ => return None,
        };
        let uri = p.page.selected_skill_uri().map(str::to_owned);
        let primary = p.primary;
        // The host callback compares the authenticated primary bytes using
        // the existing YAML parser. It never supplies replacement bytes.
        let answer = project_from_capture(
            &mut p.page,
            &p.messages,
            CaptureFacts {
                attempted_modern: e.attempted_modern,
                name: &e.server_name,
                returncode: e.returncode,
                timed_out: e.timed_out,
                stdout_size: p.stdout_size,
                stderr_size: e.stderr_bytes,
                stderr_digest: &e.stderr_sha256,
                skill_uri: uri.as_deref(),
                origin: e.origin.as_deref(),
            },
            |_| analyzer,
            |bytes| {
                let Some((bound, expected)) = primary.as_ref() else {
                    return None;
                };
                if bound != bytes {
                    return None;
                }
                Some(if v.primary_matches == Some(true) {
                    expected.clone()
                } else {
                    Value::Null
                })
            },
        )?;
        serde_json::json!({"operation":operation,"evidence_sha256":digest,"result":answer})
    } else {
        serde_json::json!({"operation":operation,"evidence_sha256":digest,"tools_json":material["tools_json"],"primary":material["primary"]})
    };
    Some(serde_json::json!({"schema":SCHEMA,"request_sha256":sha(input),"body":body}))
}
