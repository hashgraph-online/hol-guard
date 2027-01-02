//! Bound passive MCP scanner projection entrypoint; no server launch or network.
use crate::scanner_mcp_discovery::{final_answer, http_answer, session_answer, MAX_REQUEST};
use serde_json::Value;

pub(crate) const COMMAND: &str = "scanner-mcp-discovery";
pub(crate) const FEATURE: &str = "native-scanner-mcp-discovery-v1";
pub(crate) const DEEP_FEATURE: &str = "native-scanner-mcp-discovery-deep-v2";
const INVALID: &str = "invalid scanner MCP discovery request";
pub(crate) fn project(bytes: &[u8]) -> Result<Value, String> {
    if bytes.len() > MAX_REQUEST {
        return Err(INVALID.into());
    }
    // Frame construction is iterative. Existing Value cloning, canonical
    // hashing and metadata comparisons are bounded but may recurse through
    // deep containers. Keep all raw Value lifetimes on a bounded stack.
    std::thread::scope(|scope| {
        std::thread::Builder::new()
            .name("scanner-mcp-discovery".into())
            .stack_size(64 * 1024 * 1024)
            .spawn_scoped(scope, || project_on_stack(bytes))
            .map_err(|_| INVALID.to_owned())?
            .join()
            .map_err(|_| INVALID.to_owned())?
    })
}
fn project_on_stack(bytes: &[u8]) -> Result<Value, String> {
    // The two typed schemas each reject unknown fields and malformed
    // operations. Never dispatch a second schema after a failed operation.
    let value: Value = serde_json::from_slice(bytes).map_err(|_| INVALID)?;
    match value.get("operation").and_then(Value::as_str) {
        Some("begin" | "advance") => session_answer(bytes),
        Some("prepare" | "finish") => final_answer(bytes),
        Some("http_exchange" | "http_prepare" | "http_finish") => http_answer(bytes),
        Some("diagnose") => diagnose(bytes),
        Some("disposable_reply" | "disposable_inventory") => {
            crate::scanner_mcp_discovery::disposable_answer(bytes)
        }
        _ => None,
    }
    .ok_or_else(|| INVALID.into())
}
#[test]
fn unknown_operations_and_unbounded_requests_refused() {
    assert!(project(br#"{"operation":"tools/call"}"#).is_err());
    assert!(project(&vec![0; MAX_REQUEST + 1]).is_err());
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Diagnostic {
    schema: String,
    operation: String,
    capture_base64: String,
    session: bool,
}

fn diagnose(bytes: &[u8]) -> Option<Value> {
    use base64::Engine;
    use sha2::{Digest, Sha256};
    const SCHEMA: &str = "guard.scanner-mcp-discovery-diagnostic.v1";
    let request: Diagnostic = serde_json::from_slice(bytes).ok()?;
    if request.schema != SCHEMA
        || request.operation != "diagnose"
        || request.capture_base64.len() > (256usize * 1024).div_ceil(3) * 4
    {
        return None;
    }
    let capture = base64::engine::general_purpose::STANDARD
        .decode(request.capture_base64)
        .ok()?;
    if capture.len() > 256 * 1024 {
        return None;
    }
    let message = crate::scanner_mcp_discovery::frame_diagnostic(&capture, request.session);
    Some(
        serde_json::json!({"schema":SCHEMA,"request_sha256":format!("{:x}",Sha256::digest(bytes)),"message":message}),
    )
}

#[test]
fn deep_native_discovery_handles_bounded_capture_without_legacy() {
    use base64::Engine;
    // Passive synthetic notification only; the request performs no I/O.
    for (depth, expected) in [(160, true), (1_000, true), (5_000, true), (10_001, false)] {
        let input = format!(
            "{{\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{{\"fixture\":{}null{}}}}}",
            "[".repeat(depth),
            "]".repeat(depth)
        );
        let wire = serde_json::to_vec(&serde_json::json!({
            "schema": "guard.scanner-mcp-discovery-diagnostic.v1",
            "operation": "diagnose",
            "capture_base64": base64::engine::general_purpose::STANDARD.encode(input),
            "session": false,
        }))
        .unwrap();
        let result = project(&wire).unwrap();
        assert_eq!(result["message"].is_null(), expected, "depth {depth}");
    }
}

#[test]
fn deep_session_retains_issued_frames_and_rejects_changed_capture() {
    use base64::Engine;
    use serde_json::json;
    const SCHEMA: &str = "guard.scanner-mcp-discovery-session.v1";
    fn call(value: Value) -> Result<Value, String> {
        project(&serde_json::to_vec(&value).unwrap()).map(|v| v["body"].clone())
    }
    fn advance(state: &Value, capture: &[u8]) -> Result<Value, String> {
        call(json!({"schema":SCHEMA,"operation":"advance","state":state,
            "capture_base64":base64::engine::general_purpose::STANDARD.encode(capture)}))
    }
    let first=br#"{"jsonrpc":"2.0","id":1,"result":{"resultType":"complete","supportedVersions":["2026-07-28"],"capabilities":{"tools":{}},"ttlMs":10,"cacheScope":"private"}}"#;
    for framed in [false, true] {
        let frame = |raw: &[u8]| {
            if framed {
                [
                    format!("Content-Length: {}\r\n\r\n", raw.len()).as_bytes(),
                    raw,
                ]
                .concat()
            } else {
                [raw, b"\n"].concat()
            }
        };
        let initial=call(json!({"schema":SCHEMA,"operation":"begin","protocol":"2026-07-28","version":"3.63.0","skill_uri":null})).unwrap();
        let first = frame(first);
        let started = advance(&initial["state"], &first).unwrap();
        assert!(started["write"].as_str().unwrap().contains("tools/list"));
        let progress=format!("{{\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{{\"fixture\":\"{}\"}}}}","[".repeat(300));
        let progress = frame(progress.as_bytes());
        let mut partial = started.clone();
        for size in progress.len() - 41..progress.len() - 4 {
            let mut capture = first.clone();
            capture.extend_from_slice(&progress[..size]);
            partial = advance(&partial["state"], &capture).unwrap();
            assert_eq!(partial["write"], "");
            assert_eq!(partial["done"], false);
        }
        let mut capture = first.clone();
        capture.extend_from_slice(&progress);
        let deep=format!("{{\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{{\"fixture\":{}null{}}}}}","[".repeat(160),"]".repeat(160));
        if !framed {
            capture.extend_from_slice("\u{a0}".as_bytes());
        }
        capture.extend_from_slice(&frame(deep.as_bytes()));
        let after = advance(&partial["state"], &capture).unwrap();
        assert_eq!(after["write"], "");
        assert_eq!(after["done"], false);
        assert_eq!(
            after["state"]["page"]["sent"],
            started["state"]["page"]["sent"]
        );
        assert_eq!(
            after["state"]["page"]["requests"],
            started["state"]["page"]["requests"]
        );
        let mut changed = capture.clone();
        let index = changed.iter().position(|b| *b == b'1').unwrap();
        changed[index] = b'2';
        assert!(advance(&after["state"], &changed).is_err());
    }
}
