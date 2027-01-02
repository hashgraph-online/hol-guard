//! Bound passive MCP scanner projection entrypoint; no server launch or network.
use crate::scanner_mcp_discovery::{final_answer, http_answer, session_answer, MAX_REQUEST};
use serde_json::Value;

pub(crate) const COMMAND: &str = "scanner-mcp-discovery";
pub(crate) const FEATURE: &str = "native-scanner-mcp-discovery-v1";
const INVALID: &str = "invalid scanner MCP discovery request";
pub(crate) fn project(bytes: &[u8]) -> Result<Value, String> {
    if bytes.len() > MAX_REQUEST {
        return Err(INVALID.into());
    }
    // The two typed schemas each reject unknown fields and malformed
    // operations. Never dispatch a second schema after a failed operation.
    let value: Value = serde_json::from_slice(bytes).map_err(|_| INVALID)?;
    match value.get("operation").and_then(Value::as_str) {
        Some("begin" | "advance") => session_answer(bytes),
        Some("prepare" | "finish") => final_answer(bytes),
        Some("http_exchange" | "http_prepare" | "http_finish") => http_answer(bytes),
        _ => None,
    }
    .ok_or_else(|| INVALID.into())
}
#[test]
fn unknown_operations_and_unbounded_requests_refused() {
    assert!(project(br#"{"operation":"tools/call"}"#).is_err());
    assert!(project(&vec![0; MAX_REQUEST + 1]).is_err());
}
