//! What the harness is told when a boxed stdio MCP server does not start
//! (GSR-T065).
//!
//! Eligible boxed MCP launches are refused before a child starts while
//! launch identity and overlay settlement remain unverified. Every client
//! request receives the same explicit refusal, without an unboxed fallback.

use std::cell::RefCell;
use std::rc::Rc;
use std::time::Duration;

use serde_json::{json, Value};

use crate::mcp_relay_host::{HostLink, HostRead};

/// The JSON-RPC server error code for a failed start.
const START_FAILED: i64 = -32000;
/// The longest server name the message repeats.
const NAME_LIMIT: usize = 64;

/// The error a spawn reports when a server that qualified for the box cannot
/// be launched in it. The server is never started outside the box instead.
pub(crate) const BOX_REFUSED: &str = "box_launch_unavailable";

fn shown_name(server: &str) -> String {
    server
        .chars()
        .filter(|ch| !ch.is_control())
        .take(NAME_LIMIT)
        .collect()
}

/// The message the client shows when the boxed route is unverified.
pub(crate) fn launch_refused(server: &str, _harness: &str) -> String {
    let name = shown_name(server);
    format!(
        "MCP server '{name}' did not start: the workspace sandbox could not start it \
         because final launch identity and call settlement are not yet verified. \
         The server is not run outside the sandbox in its place. \
         Retry after Guard provides verified boxed MCP support."
    )
}

/// The error response to one request.
pub(crate) fn error_response(id: &Value, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {"code": START_FAILED, "message": message},
    })
}

struct Inner<H> {
    host: H,
    /// The id of the last request the client sent that has no response yet.
    pending: Option<Value>,
}

/// A client link the relay and the failure report both hold, so the report
/// can answer the request the relay was serving when the server ended.
pub(crate) struct Shared<H>(Rc<RefCell<Inner<H>>>);

impl<H> Clone for Shared<H> {
    fn clone(&self) -> Self {
        Self(Rc::clone(&self.0))
    }
}

impl<H: HostLink> Shared<H> {
    pub(crate) fn new(host: H) -> Self {
        Self(Rc::new(RefCell::new(Inner {
            host,
            pending: None,
        })))
    }

    /// Answer the unanswered request, then every later one, with `message`
    /// until the client closes. The relay's exit status.
    pub(crate) fn refuse_all(&self, message: &str) -> i32 {
        let mut link = self.clone();
        let unanswered = self.0.borrow_mut().pending.take();
        if let Some(id) = unanswered {
            let _ = link.send(&error_response(&id, message));
        }
        loop {
            match link.next(None) {
                HostRead::Message(request, _) => {
                    let Some(id) = request_id(&request) else {
                        continue;
                    };
                    if link.send(&error_response(&id, message)).is_err() {
                        return 1;
                    }
                }
                HostRead::Timeout => continue,
                HostRead::Eof | HostRead::Invalid(_) => return 1,
            }
        }
    }
}

/// The id of a request: a message that names a method and carries an id.
fn request_id(message: &Value) -> Option<Value> {
    message.get("method")?;
    message.get("id").filter(|id| !id.is_null()).cloned()
}

impl<H: HostLink> HostLink for Shared<H> {
    fn next(&mut self, timeout: Option<Duration>) -> HostRead {
        let mut inner = self.0.borrow_mut();
        let read = inner.host.next(timeout);
        if let HostRead::Message(message, _) = &read {
            if let Some(id) = request_id(message) {
                inner.pending = Some(id);
            }
        }
        read
    }

    fn send(&mut self, message: &Value) -> Result<(), String> {
        let mut inner = self.0.borrow_mut();
        let answers = message.get("method").is_none()
            && message.get("id").is_some()
            && message.get("id") == inner.pending.as_ref();
        let sent = inner.host.send(message);
        if answers && sent.is_ok() {
            inner.pending = None;
        }
        sent
    }
}

#[cfg(all(test, unix))]
#[path = "mcp_relay_box_failure_tests.rs"]
mod tests;
