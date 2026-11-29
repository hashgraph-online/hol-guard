//! One loopback daemon request made from inside the runtime, for runtime commands that talk to the
//! daemon themselves rather than through the Python client.

use serde_json::Value;

/// Send `method path` with an optional JSON body; the same answer `daemon-client request` prints:
/// `{"ok": row, ...}` or `{"error": kind, "message", "status", "code", ...}`.
pub(crate) fn exchange_json(
    daemon_url: &str,
    auth: &str,
    method: &str,
    path: &str,
    body: Option<Value>,
    timeout_ms: u64,
) -> Value {
    let request = super::Request {
        schema: super::SCHEMA.to_owned(),
        op: "request".to_owned(),
        daemon_url: daemon_url.to_owned(),
        auth: auth.to_owned(),
        method: method.to_owned(),
        path: path.to_owned(),
        body,
        timeout_ms,
        max_bytes: None,
        if_none_match: None,
        route: String::new(),
        item_key: String::new(),
        params: None,
        extension_id: String::new(),
    };
    super::answer(&request)
}
