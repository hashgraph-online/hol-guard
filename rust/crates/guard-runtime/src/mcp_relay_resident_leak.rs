//! Tells the resident what a browser call read, and asks it about a page load
//! (`browser_leak_relay.rs`).
//!
//! An answer is sent after the agent's response is on its way, on a thread of its own. The next
//! decision waits for it, so the agent cannot send on what it just read before Guard knows it.

use std::sync::mpsc::{self, Receiver};

use guard_browser_relay::page_gate::FormBody;

use super::*;
use crate::browser_leak::feed::Read;
use crate::browser_leak::inside::{answers_inside, on_this_computer};
use crate::browser_leak::relay::RESULT_SCHEMA;

/// How long one answer, or the wait for it, may take.
const LEAK_TIMEOUT: Duration = Duration::from_millis(500);

impl ResidentRelayAuthority {
    /// The allowed call `message` is about to be written.
    pub(super) fn forwarding(&mut self, message: &Value) {
        let page = self.page.current().map(str::to_owned);
        self.page.cover(message);
        let server = self.facts.as_ref().map(|facts| facts.server_name.as_str());
        let server = server.unwrap_or_default();
        self.clean.forwarding(server, message);
        self.first_click
            .forwarding(server, message, page.as_deref());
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
        // Pages of a site the person stays signed in on are the person's.
        if self
            .first_click
            .restored(&crate::browser_turn::desk().restored())
        {
            self.clean.end();
        }
        self.first_click
            .answered(tool, self.page.current(), &read.text, read.cut);
        let started = self.page.started_package().is_some();
        let page = self.page.current();
        let inside = page.is_some_and(answers_inside);
        let clean = started && self.clean.holds() && !inside;
        // Text from the company's own network is the person's, whatever browser showed it.
        let throwaway = started
            && self.first_click.throwaway()
            && (!inside || page.is_some_and(on_this_computer));
        let step = json!({"answer": {
            "server": facts.server_name,
            "tool": tool,
            "arguments": params.get("arguments").unwrap_or(&Value::Null),
            "page": page,
            "text": read.text,
            "cut": read.cut,
            "picture": read.picture,
            "clean": clean,
            "throwaway": throwaway,
            "signed_in": self.first_click.signed_in(),
            "load": self.page_loads,
        }});
        let Some(payload) = leak_payload(&facts.guard_home, step) else {
            return;
        };
        let state_base = Path::new(&facts.guard_home).join(STATE_DIRECTORY);
        // What the resident did not take yet goes first, and what it never took stays.
        if !self.await_feed() {
            return self.unfed.push_back(payload);
        }
        let (sender, answered) = mpsc::channel();
        let sent = payload.clone();
        let started = std::thread::Builder::new()
            .name("browser-leak-feed".to_owned())
            .spawn(move || {
                let deadline = Instant::now() + LEAK_TIMEOUT;
                let answer = discover(&state_base)
                    .and_then(|resident| send(&resident, &sent, deadline).ok());
                let _ = sender.send(answer.is_some_and(|answer| recorded(&answer)));
            });
        self.feed = started.is_ok().then_some(answered);
        self.unfed.push_back(payload);
    }

    /// Waits until the resident has read every answer so far. An answer it did not confirm is sent
    /// again. While one is left, Guard does not know what the agent read, so nothing goes on.
    pub(super) fn await_feed(&mut self) -> bool {
        if let Some(answered) = self.feed.take() {
            if answered.recv_timeout(LEAK_TIMEOUT) == Ok(true) {
                self.unfed.pop_front();
            }
        }
        let Some(guard_home) = self.facts.as_ref().map(|facts| facts.guard_home.clone()) else {
            return self.unfed.is_empty();
        };
        let deadline = Instant::now() + LEAK_TIMEOUT;
        while let Some(payload) = self.unfed.pop_front() {
            let answer = self.exchange_until(Path::new(&guard_home), &payload, deadline);
            if !answer.is_some_and(|answer| recorded(&answer)) {
                self.unfed.push_front(payload);
                return false;
            }
        }
        true
    }

    pub(super) fn ask_load(
        &mut self,
        url: &str,
        redirected: bool,
        body: &FormBody,
    ) -> Option<bool> {
        if !self.await_feed() {
            return None;
        }
        let guard_home = self.facts.as_ref()?.guard_home.clone();
        let body = match body {
            FormBody::Text(text) if text.len() > MAX_FORM_BYTES => &FormBody::Unread,
            body => body,
        };
        let step = json!({"load": {
            "url": url,
            "body": if let FormBody::Text(text) = body { Some(text) } else { None },
            "unread": *body == FormBody::Unread,
            "redirected": redirected,
            "persons": crate::browser_turn::desk().is_on(),
        }});
        let payload = leak_payload(&guard_home, step)?;
        let output = self.exchange(Path::new(&guard_home), &payload)?;
        leaves(&output)
    }
}

/// A longer form is not read. No sign-in sends one.
const MAX_FORM_BYTES: usize = 256 * 1024;

pub(super) type Feed = Receiver<bool>;

fn leak_payload(guard_home: &str, step: Value) -> Option<Vec<u8>> {
    let session = request::noise_session()?;
    let payload = json!({
        "operation": "browser_leak",
        "request": {"guard_home": guard_home, "session": session, "step": step},
    });
    serde_json::to_vec(&payload).ok()
}

/// Whether the resident says it read an answer.
fn recorded(output: &[u8]) -> bool {
    serde_json::from_slice::<Value>(output).is_ok_and(|answer| {
        answer.get("schema").and_then(Value::as_str) == Some(RESULT_SCHEMA)
            && answer.get("recorded") == Some(&Value::Bool(true))
    })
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
    fn only_the_residents_own_word_confirms_an_answer() {
        let said = |answer: Value| super::recorded(answer.to_string().as_bytes());
        assert!(said(json!({"schema": RESULT_SCHEMA, "recorded": true})));
        assert!(!said(json!({"schema": RESULT_SCHEMA, "recorded": false})));
        assert!(!said(json!({"schema": "other", "recorded": true})));
        assert!(!super::recorded(b"busy"));
    }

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
