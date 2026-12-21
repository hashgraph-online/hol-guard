use std::collections::VecDeque;

use super::*;

type Log = Rc<RefCell<Vec<Value>>>;

struct FakeHost {
    inbox: VecDeque<HostRead>,
    sent: Log,
}

impl FakeHost {
    fn with(messages: Vec<Value>) -> (Self, Log) {
        let sent: Log = Rc::default();
        let host = Self {
            inbox: messages
                .into_iter()
                .map(|message| HostRead::Message(message, None))
                .collect(),
            sent: Rc::clone(&sent),
        };
        (host, sent)
    }
}

impl HostLink for FakeHost {
    fn next(&mut self, _timeout: Option<Duration>) -> HostRead {
        self.inbox.pop_front().unwrap_or(HostRead::Eof)
    }

    fn send(&mut self, message: &Value) -> Result<(), String> {
        self.sent.borrow_mut().push(message.clone());
        Ok(())
    }
}

fn request(id: i64, method: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "method": method})
}

#[test]
fn the_message_names_the_server_the_reason_and_the_recovery() {
    let message = start_failure("files", "codex", 126);
    assert!(message.contains("'files'"), "{message}");
    assert!(
        message.contains("the workspace sandbox could not start it"),
        "{message}"
    );
    assert!(message.contains("exit code 126"), "{message}");
    assert!(
        message.contains("hol-guard sandbox entry off --harness codex"),
        "{message}"
    );
}

#[test]
fn a_server_name_cannot_carry_control_characters_or_run_long() {
    let name = format!("files\u{1b}[2J\n{}", "x".repeat(200));
    let message = start_failure(&name, "codex", 1);
    assert!(!message.chars().any(char::is_control), "{message:?}");
    assert!(message.len() < 500, "{} bytes", message.len());
}

#[test]
fn the_request_the_relay_was_serving_gets_the_reason_not_silence() {
    // The relay read the client's initialize, then the server ended.
    let (host, sent) = FakeHost::with(vec![request(7, "initialize"), request(8, "tools/list")]);
    let mut shared = Shared::new(host);
    assert!(matches!(shared.next(None), HostRead::Message(..)));
    let message = start_failure("files", "codex", 126);
    assert_eq!(shared.refuse_all(&message), 1);
    let sent = sent.borrow();
    let ids: Vec<i64> = sent
        .iter()
        .map(|reply| reply["id"].as_i64().unwrap())
        .collect();
    assert_eq!(ids, [7, 8], "every request is answered once");
    assert!(sent.iter().all(|reply| {
        reply["error"]["message"] == message.as_str() && reply["error"]["code"] == START_FAILED
    }));
}

#[test]
fn a_request_the_relay_already_answered_is_not_answered_twice() {
    let (host, sent) = FakeHost::with(vec![request(3, "tools/list")]);
    let mut shared = Shared::new(host);
    assert!(matches!(shared.next(None), HostRead::Message(..)));
    shared
        .send(&json!({"jsonrpc": "2.0", "id": 3, "result": {"tools": []}}))
        .unwrap();
    shared.refuse_all("reason");
    assert_eq!(sent.borrow().len(), 1, "only the relay's own answer");
}

#[test]
fn notifications_get_no_reply() {
    let notice = json!({"jsonrpc": "2.0", "method": "notifications/initialized"});
    let (host, sent) = FakeHost::with(vec![notice, request(2, "ping")]);
    let shared = Shared::new(host);
    shared.refuse_all("reason");
    let sent = sent.borrow();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0]["id"], 2);
}

#[test]
fn a_refused_launch_names_the_server_and_the_recovery_without_running_it_unboxed() {
    let message = launch_refused("files", "codex");
    assert!(message.contains("MCP server 'files' did not start"));
    assert!(message.contains("sandbox could not start it"));
    assert!(message.contains("not run outside the sandbox"));
    assert!(message.contains("hol-guard sandbox entry off --harness codex"));
}
