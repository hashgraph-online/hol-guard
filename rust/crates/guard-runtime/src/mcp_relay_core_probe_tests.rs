//! BP-T062: the page probe the relay sends before a site grant covers a call
//! that names no URL.

use serde_json::json;

use super::*;
use crate::mcp_relay_authority::ForwardTicket;

/// Asks for the page probe, then answers with how many probe answers it saw.
#[derive(Default)]
struct ProbingAuthority {
    /// The probe answers the relay handed back, in order.
    probed: Vec<Option<Value>>,
    /// Ask for a second probe for the same call instead of deciding it.
    insistent: bool,
    /// Forward the call once probed instead of answering it.
    forwarding: bool,
}

impl RelayAuthority for ProbingAuthority {
    fn decide(
        &mut self,
        message: &Value,
        _params: &Map<String, Value>,
        _order: Option<&[String]>,
        catalog: &RelayCatalog,
    ) -> ToolCallVerdict {
        if self.insistent || self.probed.is_empty() {
            return ToolCallVerdict::ConfirmPage(probe_params());
        }
        if self.forwarding {
            return ToolCallVerdict::Forward(ForwardTicket {
                message: message.clone(),
                expected: catalog.snapshot(),
                evidence: None,
            });
        }
        ToolCallVerdict::Respond(json!({
            "jsonrpc": "2.0",
            "id": message["id"].clone(),
            "result": {"probed": self.probed.len()},
        }))
    }

    fn page_probed(&mut self, response: Option<&Value>) {
        self.probed.push(response.cloned());
    }

    fn boundary_changed(&mut self, ticket: ForwardTicket) -> Value {
        json!({"jsonrpc": "2.0", "id": ticket.message["id"].clone(), "boundary": true})
    }

    fn complete(&mut self, _ticket: ForwardTicket, response: Value) -> Value {
        response
    }
}

fn probe_params() -> Value {
    json!({"name": "list_pages", "arguments": {}})
}

fn click(id: i64) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "method": "tools/call",
        "params": {"name": "click", "arguments": {"uid": "e3"}}})
}

fn is_probe_id(id: &Value) -> bool {
    id.as_str()
        .is_some_and(|id| id.starts_with("guard-page-probe-"))
}

#[test]
fn the_probe_is_the_relays_own_call_and_its_answer_decides_again() {
    let host = FakeHost::with(vec![click(3)]);
    let mut relay = relay(FakeChild::replying(), host, ProbingAuthority::default());
    assert_eq!(relay.serve(), Ok(RelayExit::HostClosed));
    // The child got the probe the authority named, under a relay-owned id.
    assert_eq!(relay.child.sent.len(), 1);
    let sent = &relay.child.sent[0];
    assert!(is_probe_id(&sent["id"]), "{sent}");
    assert_eq!(sent["method"], json!("tools/call"));
    assert_eq!(sent["params"], probe_params());
    // Its answer went to the authority, never to the host.
    assert_eq!(
        relay.authority.probed,
        vec![Some(echo(sent["id"].clone(), "tools/call"))]
    );
    assert_eq!(
        relay.host.sent,
        vec![json!({"jsonrpc": "2.0", "id": 3, "result": {"probed": 1}})]
    );
}

#[test]
fn the_call_decides_before_any_frame_after_the_probe_answer_is_serviced() {
    // A frame the child sends after the probe answer waits until the probed
    // call is decided, so no nested call serviced in between can take the
    // confirmation or change the page it describes.
    let child = FakeChild {
        trailing: vec![progress()],
        ..FakeChild::replying()
    };
    let host = FakeHost::with(vec![click(3)]);
    let mut relay = relay(child, host, ProbingAuthority::default());
    assert_eq!(relay.serve(), Ok(RelayExit::HostClosed));
    assert_eq!(relay.authority.probed.len(), 1);
    assert_eq!(
        relay.host.sent.first(),
        Some(&json!({"jsonrpc": "2.0", "id": 3, "result": {"probed": 1}}))
    );
}

#[test]
fn a_probe_that_is_not_answered_in_time_hands_back_nothing() {
    let host = FakeHost::with(vec![click(3)]);
    let mut relay = relay(FakeChild::default(), host, ProbingAuthority::default());
    relay.probe_timeout = Duration::from_millis(10);
    assert_eq!(relay.serve(), Ok(RelayExit::HostClosed));
    assert_eq!(relay.authority.probed, vec![None]);
    // A missed probe does not quarantine the child.
    assert!(!relay.child.quarantined);
    assert_eq!(
        relay.host.sent,
        vec![json!({"jsonrpc": "2.0", "id": 3, "result": {"probed": 1}})]
    );
}

#[test]
fn a_late_probe_answer_is_dropped_once_by_its_id() {
    let mut relay = relay(
        FakeChild::default(),
        FakeHost::default(),
        ProbingAuthority::default(),
    );
    relay.probe_timeout = Duration::from_millis(10);
    assert_eq!(relay.probe_page(probe_params()), Ok(None));
    let id = relay.child.sent[0]["id"].clone();
    let late = echo(id, "tools/call");
    assert!(relay.late_probes.take(&late));
    assert!(!relay.late_probes.take(&late));
    // Another session's response with an unrelated id is not a late probe.
    assert!(!relay.late_probes.take(&echo(json!(7), "tools/call")));
}

#[test]
fn a_second_probe_for_one_call_decides_nothing() {
    let host = FakeHost::with(vec![click(3)]);
    let authority = ProbingAuthority {
        insistent: true,
        ..ProbingAuthority::default()
    };
    let mut relay = relay(FakeChild::replying(), host, authority);
    assert_eq!(relay.serve(), Ok(RelayExit::HostClosed));
    assert_eq!(relay.child.sent.len(), 1);
    assert_eq!(relay.authority.probed.len(), 1);
    assert_eq!(relay.host.sent.len(), 1);
    let answer = &relay.host.sent[0];
    assert_eq!(answer["id"], json!(3));
    assert!(answer
        .get("result")
        .and_then(|result| result.get("probed"))
        .is_none());
}

fn reverse_request() -> Value {
    json!({"jsonrpc": "2.0", "id": 90, "method": "sampling/createMessage", "params": {}})
}

fn host_notice() -> Value {
    json!({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 5}})
}

fn reverse_reply() -> Value {
    json!({"jsonrpc": "2.0", "id": 90, "result": {}})
}

#[test]
fn a_probe_answer_after_host_traffic_was_handled_is_dropped() {
    // While the probe waits, the child asks the host something and the host
    // sends another message before it answers. That message may have moved
    // the page, so the probe's answer no longer describes it.
    let mut child = FakeChild::default();
    child.queue.push_back(Step::Timeout);
    child.queue.push_back(Step::Frame(reverse_request()));
    child.queue.push_back(Step::Frame(echo(
        json!("guard-page-probe-0000000000000000-1"),
        "tools/call",
    )));
    let host = FakeHost::with(vec![click(3), host_notice(), reverse_reply()]);
    let mut relay = relay(child, host, ProbingAuthority::default());
    relay.probe_nonce = 0;
    assert_eq!(relay.serve(), Ok(RelayExit::HostClosed));
    assert_eq!(relay.authority.probed, vec![None]);
}

#[test]
fn a_call_decided_without_its_dropped_probe_answer_is_still_written() {
    // The probe answer is dropped after host traffic, so the decision used
    // no page. Nothing the decision relied on moved, so the call goes out.
    let mut child = FakeChild::default();
    child.queue.push_back(Step::Timeout);
    child.queue.push_back(Step::Frame(reverse_request()));
    child.queue.push_back(Step::Frame(echo(
        json!("guard-page-probe-0000000000000000-1"),
        "tools/call",
    )));
    child
        .queue
        .push_back(Step::Frame(echo(json!(3), "tools/call")));
    let host = FakeHost::with(vec![click(3), host_notice(), reverse_reply()]);
    let authority = ProbingAuthority {
        forwarding: true,
        ..ProbingAuthority::default()
    };
    let mut relay = relay(child, host, authority);
    relay.probe_nonce = 0;
    assert_eq!(relay.serve(), Ok(RelayExit::HostClosed));
    assert_eq!(relay.authority.probed, vec![None]);
    assert!(relay.child.sent.iter().any(|sent| sent["id"] == json!(3)));
    assert_eq!(relay.host.sent.last(), Some(&echo(json!(3), "tools/call")));
}

#[test]
fn a_probed_call_is_not_written_after_host_traffic_at_the_quiet_edge() {
    let mut child = FakeChild::default();
    child.quiet.push_back(Ok(Quiet::Frame(reverse_request())));
    let host = FakeHost::with(vec![host_notice(), reverse_reply()]);
    let mut relay = relay(child, host, ProbingAuthority::default());
    let expected = relay.catalog.snapshot();
    let mark = Some(relay.nested);
    let guarded = relay.forward_guarded(&click(3), &expected, mark);
    assert!(matches!(guarded, Ok(Guarded::BoundaryChanged)));
    // Only the host's reply to the reverse request reached the child.
    assert!(relay.child.sent.iter().all(|sent| sent["id"] != json!(3)));
}

#[test]
fn an_unprobed_call_is_still_written_after_host_traffic_at_the_quiet_edge() {
    let mut child = FakeChild::replying();
    child.quiet.push_back(Ok(Quiet::Frame(reverse_request())));
    let host = FakeHost::with(vec![host_notice(), reverse_reply()]);
    let mut relay = relay(child, host, ProbingAuthority::default());
    let expected = relay.catalog.snapshot();
    let guarded = relay.forward_guarded(&click(3), &expected, None);
    assert!(matches!(guarded, Ok(Guarded::Response(_))));
    assert!(relay.child.sent.iter().any(|sent| sent["id"] == json!(3)));
}

#[test]
fn a_probe_mark_holds_only_while_no_host_message_was_handled() {
    let mut relay = relay(
        FakeChild::default(),
        FakeHost::default(),
        ProbingAuthority::default(),
    );
    assert!(!relay.moved_since(None));
    assert!(!relay.moved_since(Some(0)));
    relay.nested = 1;
    assert!(relay.moved_since(Some(0)));
    assert!(!relay.moved_since(Some(1)));
    assert!(!relay.moved_since(None));
}

#[test]
fn no_probe_is_sent_while_a_reverse_request_is_serviced() {
    let mut relay = relay(
        FakeChild::replying(),
        FakeHost::default(),
        ProbingAuthority::default(),
    );
    relay.depth = 1;
    assert_eq!(relay.probe_page(probe_params()), Ok(None));
    relay.depth = 0;
    assert_eq!(relay.probe_page(json!("list_pages")), Ok(None));
    assert!(relay.child.sent.is_empty());
}
