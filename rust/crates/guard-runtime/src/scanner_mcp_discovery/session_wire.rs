//! Bound passive native-helper session transport. No live process execution.
use super::{probe_input, DiscoveryPages, Value};
use base64::Engine;
use serde::Deserialize;
use sha2::{Digest, Sha256};
const SCHEMA: &str = "guard.scanner-mcp-discovery-session.v1";
const MAX_CAPTURE: usize = 256 * 1024;
pub const MAX_REQUEST: usize = 2 * 1024 * 1024;
fn sha(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
#[derive(Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
enum Request {
    Begin {
        schema: String,
        protocol: String,
        version: String,
        skill_uri: Option<String>,
    },
    Advance {
        schema: String,
        state: State,
        capture_base64: String,
    },
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct State {
    page: Value,
    captured_bytes: usize,
    captured_sha256: String,
}
fn encode_state(page: &DiscoveryPages, capture: &[u8]) -> Value {
    serde_json::json!({"page":page.export_state(),"captured_bytes":capture.len(),"captured_sha256":sha(capture)})
}
pub fn session_answer(input: &[u8]) -> Option<Value> {
    if input.len() > MAX_REQUEST {
        return None;
    }
    let request: Request = serde_json::from_slice(input).ok()?;
    let body = match request {
        Request::Begin {
            schema,
            protocol,
            version,
            skill_uri,
        } => {
            if schema != SCHEMA
                || !super::summary::VERSIONS.contains(&protocol.as_str())
                || version.len() > 64
                || !version.is_ascii()
                || skill_uri.as_ref().is_some_and(|s| s.len() > MAX_CAPTURE)
            {
                return None;
            }
            let page = DiscoveryPages::with_skill(&protocol, &version, skill_uri);
            serde_json::json!({"operation":"begin","state":encode_state(&page,b""),"write":probe_input(&protocol,&version),"done":false})
        }
        Request::Advance {
            schema,
            state,
            capture_base64,
        } => {
            if schema != SCHEMA
                || state.captured_bytes > MAX_CAPTURE
                || capture_base64.len() > MAX_CAPTURE.div_ceil(3) * 4
            {
                return None;
            }
            let capture = base64::engine::general_purpose::STANDARD
                .decode(capture_base64)
                .ok()?;
            if capture.len() > MAX_CAPTURE
                || capture.len() < state.captured_bytes
                || sha(&capture[..state.captured_bytes]) != state.captured_sha256
            {
                return None;
            }
            let mut page = DiscoveryPages::restore_state(state.page)?;
            let (write, done) = page.advance(&capture);
            serde_json::json!({"operation":"advance","state":encode_state(&page,&capture),"write":write,"done":done})
        }
    };
    Some(serde_json::json!({"schema":SCHEMA,"request_sha256":sha(input),"body":body}))
}
#[cfg(test)]
mod tests {
    use super::*;
    fn answer(value: &Value) -> Value {
        let input = serde_json::to_vec(value).unwrap();
        let response = session_answer(&input).unwrap();
        assert_eq!(response["request_sha256"], sha(&input));
        response["body"].clone()
    }
    #[test]
    fn bound_session_refuses_changed_capture_and_malformed_state() {
        let begin = answer(
            &serde_json::json!({"operation":"begin","schema":SCHEMA,"protocol":"2026-07-28","version":"3.63.0","skill_uri":null}),
        );
        let raw=br#"{"jsonrpc":"2.0","id":1,"result":{"resultType":"complete","capabilities":{},"supportedVersions":["2026-07-28"]}}"#;
        let first = answer(
            &serde_json::json!({"operation":"advance","schema":SCHEMA,"state":begin["state"],"capture_base64":base64::engine::general_purpose::STANDARD.encode(raw)}),
        );
        let mut modified = raw.to_vec();
        modified[1] = b' ';
        let req = serde_json::json!({"operation":"advance","schema":SCHEMA,"state":first["state"],"capture_base64":base64::engine::general_purpose::STANDARD.encode(modified)});
        assert!(session_answer(&serde_json::to_vec(&req).unwrap()).is_none());
        let mut invalid = first["state"].clone();
        invalid["page"]["requests"][0]["field"] = serde_json::json!("tools/call");
        let req = serde_json::json!({"operation":"advance","schema":SCHEMA,"state":invalid,"capture_base64":base64::engine::general_purpose::STANDARD.encode(raw)});
        assert!(session_answer(&serde_json::to_vec(&req).unwrap()).is_none());
    }
}
