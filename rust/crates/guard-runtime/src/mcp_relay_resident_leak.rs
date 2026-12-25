//! Tells the resident what a browser call read, and asks it about a page load
//! (`browser_leak_relay.rs`).
//!
//! An answer is sent after the agent's response is on its way, on a thread of its own. The next
//! decision waits for it, so the agent cannot send on what it just read before Guard knows it.

use std::sync::mpsc::{self, Receiver};

use super::*;
use crate::browser_leak::feed::Read;
use crate::browser_leak::relay::RESULT_SCHEMA;

/// How long one answer, or the wait for it, may take.
const LEAK_TIMEOUT: Duration = Duration::from_millis(500);

impl ResidentRelayAuthority {
    /// The allowed call `message` is about to be written.
    pub(super) fn forwarding(&mut self, message: &Value) {
        self.page.cover(message);
        let server = self.facts.as_ref().map(|facts| facts.server_name.as_str());
        self.clean.forwarding(server.unwrap_or_default(), message);
    }

    /// The browser answered the forwarded call `message`.
    pub(super) fn feed_answer(&mut self, message: &Value, response: &Value) {
        let Some(facts) = self.facts.as_ref() else {
            return;
        };
        let params = message.get("params").unwrap_or(&Value::Null);
        let tool = params.get("name").and_then(Value::as_str).unwrap_or("");
        if !request::is_browser_call(tool, &facts.server_name) {
            return;
        }
        let mut read = Read::default();
        read.value(response.get("result").unwrap_or(&Value::Null), 0);
        let step = json!({"answer": {
            "server": facts.server_name,
            "tool": tool,
            "arguments": params.get("arguments").unwrap_or(&Value::Null),
            "page": self.page.current(),
            "text": read.text,
            "picture": read.picture,
            "clean": self.clean.holds() && self.page.started_package().is_some(),
        }});
        let Some(payload) = leak_payload(&facts.guard_home, step) else {
            return;
        };
        let state_base = Path::new(&facts.guard_home).join(STATE_DIRECTORY);
        self.await_feed();
        let (sender, recorded) = mpsc::channel();
        let started = std::thread::Builder::new()
            .name("browser-leak-feed".to_owned())
            .spawn(move || {
                let deadline = Instant::now() + LEAK_TIMEOUT;
                if let Some(resident) = discover(&state_base) {
                    let _ = send(&resident, &payload, deadline);
                }
                let _ = sender.send(());
            });
        self.feed = started.is_ok().then_some(recorded);
    }

    /// Waits until the resident has read the last answer.
    pub(super) fn await_feed(&mut self) {
        if let Some(recorded) = self.feed.take() {
            let _ = recorded.recv_timeout(LEAK_TIMEOUT);
        }
    }

    pub(super) fn ask_load(&mut self, url: &str, redirected: bool) -> Option<bool> {
        self.await_feed();
        let guard_home = self.facts.as_ref()?.guard_home.clone();
        let step = json!({"load": {"url": url, "redirected": redirected}});
        let payload = leak_payload(&guard_home, step)?;
        let output = self.exchange(Path::new(&guard_home), &payload)?;
        leaves(&output)
    }
}

pub(super) type Feed = Receiver<()>;

fn leak_payload(guard_home: &str, step: Value) -> Option<Vec<u8>> {
    let session = request::noise_session()?;
    let payload = json!({
        "operation": "browser_leak",
        "request": {"guard_home": guard_home, "session": session, "step": step},
    });
    serde_json::to_vec(&payload).ok()
}

/// What the resident said about a page load. Any other answer is none.
fn leaves(output: &[u8]) -> Option<bool> {
    let answer: Value = serde_json::from_slice(output).ok()?;
    (answer.get("schema")?.as_str()? == RESULT_SCHEMA)
        .then(|| answer.get("leaves")?.as_bool())
        .flatten()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_residents_own_answer_lets_a_page_load() {
        let answer = |schema: &str, leaves: Value| {
            super::leaves(
                json!({"schema": schema, "leaves": leaves})
                    .to_string()
                    .as_bytes(),
            )
        };
        assert_eq!(answer(RESULT_SCHEMA, json!(false)), Some(false));
        assert_eq!(answer(RESULT_SCHEMA, json!(true)), Some(true));
        assert_eq!(answer("other", json!(false)), None);
        assert_eq!(answer(RESULT_SCHEMA, Value::Null), None);
        assert_eq!(super::leaves(b"{}"), None);
    }
}
