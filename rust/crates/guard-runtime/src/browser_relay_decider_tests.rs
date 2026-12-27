//! The protocol relay's decider over a scripted relay authority (BP-T083).

use std::collections::VecDeque;

use serde_json::{json, Map, Value};

use super::*;
use crate::mcp_relay_authority::{ClaimTicket, ForwardTicket};

pub(super) const GUARD: &str = "http://localhost:5474";

/// Answers each decide with the next scripted verdict and records what it was told.
#[derive(Default)]
pub(super) struct Scripted {
    verdicts: VecDeque<&'static str>,
    pub(super) decided: Vec<Value>,
    /// What [`RelayAuthority::load_leaves`] answers.
    pub(super) leaves: Option<bool>,
    probes: Vec<Option<Value>>,
    claimed: usize,
    completed: Vec<Value>,
    settled: usize,
    reported: Vec<Vec<Value>>,
    orders: Vec<Option<Vec<String>>>,
}

impl Scripted {
    pub(super) fn new(verdicts: &[&'static str]) -> Self {
        Self {
            verdicts: verdicts.iter().copied().collect(),
            leaves: Some(false),
            ..Self::default()
        }
    }

    fn forward(message: &Value, catalog: &RelayCatalog) -> ToolCallVerdict {
        ToolCallVerdict::Forward(ForwardTicket {
            message: message.clone(),
            expected: catalog.snapshot(),
            evidence: None,
        })
    }
}

impl RelayAuthority for Scripted {
    fn decide(
        &mut self,
        message: &Value,
        _params: &Map<String, Value>,
        order: Option<&[String]>,
        catalog: &RelayCatalog,
    ) -> ToolCallVerdict {
        self.decided.push(message.clone());
        self.orders.push(order.map(<[String]>::to_vec));
        match self.verdicts.pop_front().expect("a scripted verdict") {
            "forward" => Self::forward(message, catalog),
            "claim" => ToolCallVerdict::Claim(ClaimTicket {
                message: message.clone(),
                expected: catalog.snapshot(),
                claim: "claim-1".to_owned(),
                request: json!({}),
            }),
            "confirm" => ToolCallVerdict::ConfirmPage(json!({"name": "page"})),
            "elicit" => ToolCallVerdict::Elicit(json!({"message": "allow?"})),
            "block" => ToolCallVerdict::Respond(json!({
                "jsonrpc": "2.0",
                "id": message["id"],
                "error": {"code": -32000, "message": "Network.getAllCookies needs review"},
            })),
            other => panic!("unscripted verdict {other}"),
        }
    }

    fn load_leaves(&mut self, _url: &str, _redirected: bool) -> Option<bool> {
        self.leaves
    }

    fn claim(&mut self, ticket: ClaimTicket) -> ToolCallVerdict {
        self.claimed += 1;
        ToolCallVerdict::Forward(ForwardTicket {
            message: ticket.message,
            expected: ticket.expected,
            evidence: None,
        })
    }

    fn page_probed(&mut self, response: Option<&Value>) {
        self.probes.push(response.cloned());
    }

    fn boundary_changed(&mut self, _ticket: ForwardTicket) -> Value {
        unreachable!("the relay catalog never changes")
    }

    fn complete(&mut self, _ticket: ForwardTicket, response: Value) -> Value {
        self.completed.push(response.clone());
        response
    }

    fn settle(&mut self) {
        self.settled += 1;
    }

    fn catalog_complete(&mut self, tools: &[Value]) {
        self.reported.push(tools.to_vec());
    }
}

pub(super) fn decider(verdicts: &[&'static str]) -> AuthorityDecider<Scripted> {
    AuthorityDecider::new(Scripted::new(verdicts), vec![GUARD.to_owned()])
}

pub(super) fn facts(method: &str, site: Option<&str>, destination: Option<&str>) -> CommandFacts {
    CommandFacts {
        method: method.to_owned(),
        site: site.map(str::to_owned),
        url_bearing: matches!(method, "Page.navigate" | "Target.createTarget"),
        destination: destination.map(str::to_owned),
        script_hashes: Vec::new(),
        params_digest: "ab".repeat(32),
        page_site: site.map(str::to_owned),
        input_release: false,
        error_page: false,
        moving: None,
    }
}

fn page(url: &str) -> Option<Value> {
    Some(json!({"result": {"structuredContent": {"pageUrl": url}}}))
}

#[test]
fn the_relay_server_reports_its_one_tool_once() {
    let decider = decider(&[]);
    assert_eq!(decider.authority.reported, vec![vec![tool_definition()]]);
    assert_eq!(decider.catalog.snapshot().state, "complete");
}

#[test]
fn a_forwarded_command_is_a_protocol_tool_call_on_its_tracked_site() {
    let mut decider = decider(&["forward"]);
    let decision = decider.decide(&facts(
        "Page.captureScreenshot",
        Some("https://shop.example.com"),
        None,
    ));
    assert_eq!(decision, RelayDecision::Forward);
    let authority = &decider.authority;
    assert_eq!(
        authority.decided,
        vec![json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "protocol",
                "arguments": {
                    "method": "Page.captureScreenshot",
                    "params": {},
                    "paramsDigest": "ab".repeat(32),
                },
            },
        })]
    );
    assert_eq!(authority.probes, vec![page("https://shop.example.com")]);
    assert_eq!(
        authority.completed[0]["result"]["structuredContent"]["pageUrl"],
        "https://shop.example.com"
    );
    assert_eq!(authority.settled, 1);
}

#[test]
fn every_command_binds_its_params_digest() {
    let mut decider = decider(&["forward", "forward"]);
    let site = Some("https://shop.example.com");
    decider.decide(&facts("Runtime.evaluate", site, None));
    decider.decide(&facts("Page.captureScreenshot", site, None));
    let arguments = |index: usize| decider.authority.decided[index]["params"]["arguments"].clone();
    assert_eq!(arguments(0)["paramsDigest"], json!("ab".repeat(32)));
    assert_eq!(arguments(1)["paramsDigest"], json!("ab".repeat(32)));
}

#[test]
fn changed_typed_text_changes_the_bound_arguments() {
    let mut decider = decider(&["forward", "forward"]);
    let site = Some("https://shop.example.com");
    let mut first = facts("Input.insertText", site, None);
    first.params_digest = "01".repeat(32);
    let mut second = facts("Input.insertText", site, None);
    second.params_digest = "02".repeat(32);
    decider.decide(&first);
    decider.decide(&second);
    let arguments = |index: usize| decider.authority.decided[index]["params"]["arguments"].clone();
    assert_ne!(arguments(0), arguments(1));
}

#[test]
fn a_navigation_carries_its_destination_and_no_page() {
    let mut decider = decider(&["forward"]);
    let decision = decider.decide(&facts(
        "Page.navigate",
        Some("https://docs.example.org"),
        Some("https://docs.example.org/guide"),
    ));
    assert_eq!(decision, RelayDecision::Forward);
    let authority = &decider.authority;
    assert_eq!(
        authority.decided[0]["params"]["arguments"]["params"],
        json!({"url": "https://docs.example.org/guide"})
    );
    assert_eq!(authority.probes, vec![None]);
    assert_eq!(
        authority.completed[0]["result"]["structuredContent"]["pageUrl"],
        "https://docs.example.org/guide"
    );
}

#[test]
fn a_review_holds_the_command_with_its_reason() {
    let mut decider = decider(&["block"]);
    let decision = decider.decide(&facts(
        "Network.getAllCookies",
        Some("https://bank.example.com"),
        None,
    ));
    assert_eq!(decision, hold("Network.getAllCookies needs review"));
    assert!(decider.authority.completed.is_empty());
    assert_eq!(decider.authority.settled, 1);
}

#[test]
fn a_command_on_a_guard_page_is_held_without_asking() {
    let mut decider = decider(&[]);
    let decision = decider.decide(&facts(
        "Page.navigate",
        None,
        Some("http://localhost:5474/requests"),
    ));
    assert!(matches!(decision, RelayDecision::Hold { .. }));
    assert!(decider.authority.decided.is_empty());
    assert!(decider.authority.probes.is_empty());
}

#[test]
fn a_guard_page_in_another_spelling_is_held_with_no_configured_origin() {
    // 0x7f.1 is how a browser may spell the loopback address; 4781 is the daemon's default port.
    let mut decider = AuthorityDecider::new(Scripted::new(&[]), Vec::new());
    for (site, destination) in [
        (Some("http://0x7f.1:4781"), None),
        (None, Some("http://localhost.:4781/requests")),
    ] {
        let method = if destination.is_some() {
            "Page.navigate"
        } else {
            "Runtime.evaluate"
        };
        let decision = decider.decide(&facts(method, site, destination));
        assert!(
            matches!(decision, RelayDecision::Hold { .. }),
            "{site:?} {destination:?}"
        );
    }
    assert!(decider.authority.decided.is_empty());
}

#[test]
fn a_saved_approval_is_claimed_then_forwarded() {
    let mut decider = decider(&["claim"]);
    let decision = decider.decide(&facts(
        "Runtime.evaluate",
        Some("https://shop.example.com"),
        None,
    ));
    assert_eq!(decision, RelayDecision::Forward);
    assert_eq!(decider.authority.claimed, 1);
    assert_eq!(decider.authority.completed.len(), 1);
}

#[test]
fn a_page_confirmation_is_the_tracked_site_once() {
    let site = Some("https://shop.example.com");
    let mut confirmed = decider(&["confirm", "forward"]);
    assert_eq!(
        confirmed.decide(&facts("Page.captureScreenshot", site, None)),
        RelayDecision::Forward
    );
    assert_eq!(
        confirmed.authority.probes,
        vec![
            page("https://shop.example.com"),
            page("https://shop.example.com")
        ]
    );

    let mut twice = decider(&["confirm", "confirm"]);
    assert_eq!(
        twice.decide(&facts("Page.captureScreenshot", site, None)),
        hold(HELD)
    );
    // A command with no tracked site has no page to confirm.
    let mut siteless = decider(&["confirm"]);
    assert_eq!(
        siteless.decide(&facts("Page.captureScreenshot", None, None)),
        hold(HELD)
    );
    assert_eq!(siteless.authority.decided.len(), 1);
}

#[test]
fn a_call_that_would_prompt_waits_for_the_inbox() {
    let mut decider = decider(&["elicit"]);
    let decision = decider.decide(&facts(
        "Input.dispatchMouseEvent",
        Some("https://shop.example.com"),
        None,
    ));
    assert_eq!(decision, hold(NEEDS_APPROVAL));
}

#[test]
fn each_command_gets_its_own_call_id() {
    let mut decider = decider(&["forward", "forward"]);
    let site = Some("https://shop.example.com");
    decider.decide(&facts("DOM.getDocument", site, None));
    decider.decide(&facts("DOM.getDocument", site, None));
    let ids: Vec<&Value> = decider.authority.decided.iter().map(|m| &m["id"]).collect();
    assert_eq!(ids, vec![&json!(1), &json!(2)]);
}

#[test]
fn the_page_script_inventory_rides_with_the_confirmed_page_only() {
    let mut decider = decider(&["forward"]);
    let mut command = facts("Runtime.evaluate", Some("https://docs.example.com"), None);
    command.script_hashes = vec!["b".repeat(64)];
    decider.decide(&command);
    let authority = &decider.authority;
    assert_eq!(
        authority.probes,
        vec![Some(json!({"result": {"structuredContent": {
            "pageUrl": "https://docs.example.com",
            "scriptHashes": ["b".repeat(64)],
        }}}))]
    );
    assert!(authority.completed[0]["result"]["structuredContent"]
        .get("scriptHashes")
        .is_none());
}

#[test]
fn every_command_names_its_argument_order() {
    // The resident sends a call of two or more arguments only with their order.
    let mut relay = decider(&["forward", "forward"]);
    relay.decide(&facts(
        "Page.navigate",
        None,
        Some("https://docs.example.test/"),
    ));
    relay.decide(&facts(
        "Runtime.evaluate",
        Some("https://docs.example.test/"),
        None,
    ));
    let scripted = &relay.authority;
    assert_eq!(scripted.decided.len(), scripted.orders.len());
    for (message, order) in scripted.decided.iter().zip(&scripted.orders) {
        let arguments = message["params"]["arguments"].as_object().unwrap();
        let keys: Vec<String> = arguments.keys().cloned().collect();
        assert!(keys.len() >= 2);
        assert_eq!(Some(keys), order.clone());
    }
}

#[test]
fn a_managed_relay_forwards_the_navigation_its_mcp_call_allowed_once() {
    let allowed = "https://covered.example.test/one/";
    armed_cover("decider-one", allowed);
    // An unmanaged relay never reads the covers.
    let mut unmanaged = decider(&["block"]);
    let navigate = facts("Page.navigate", None, Some(allowed));
    assert!(matches!(
        unmanaged.decide(&navigate),
        RelayDecision::Hold { .. }
    ));
    let mut managed = decider(&["block", "block", "block"]).covered(Coverage::Named);
    // A command that is not a navigation to that exact URL is decided as before.
    let evaluate = facts("Runtime.evaluate", Some(allowed), None);
    assert!(matches!(
        managed.decide(&evaluate),
        RelayDecision::Hold { .. }
    ));
    let elsewhere = facts(
        "Page.navigate",
        None,
        Some("https://covered.example.test/two/"),
    );
    assert!(matches!(
        managed.decide(&elsewhere),
        RelayDecision::Hold { .. }
    ));
    assert_eq!(managed.authority.decided.len(), 2);
    // The allowed navigation is forwarded without asking again, and spends the cover.
    assert_eq!(managed.decide(&navigate), RelayDecision::Forward);
    assert_eq!(managed.authority.decided.len(), 2);
    assert!(matches!(
        managed.decide(&navigate),
        RelayDecision::Hold { .. }
    ));
    assert_eq!(managed.authority.decided.len(), 3);
}

#[test]
fn a_cover_never_reaches_guard_pages() {
    let guard_page = format!("{GUARD}/requests/covered");
    armed_cover("decider-guard", &guard_page);
    let mut managed = decider(&[]).covered(Coverage::Named);
    let navigate = facts("Page.navigate", None, Some(&guard_page));
    assert!(matches!(
        managed.decide(&navigate),
        RelayDecision::Hold { .. }
    ));
    assert!(managed.authority.decided.is_empty());
    assert!(crate::browser_relay_cover::take(&guard_page));
}

fn armed_cover(call: &str, url: &str) {
    let key = serde_json::to_string(call).unwrap();
    crate::browser_relay_cover::open(&key, url);
    crate::browser_relay_cover::arm(&serde_json::json!({"id": call}));
}

#[test]
fn a_managed_relay_forwards_one_routine_command_on_the_page_its_call_allowed() {
    let origin = "https://page-covered.example.test";
    let key = serde_json::to_string("decider-page").unwrap();
    crate::browser_relay_cover::open_page(&key, origin);
    crate::browser_relay_cover::arm(&serde_json::json!({"id": "decider-page"}));
    let mut managed = decider(&["block", "block", "block", "block"]).covered(Coverage::Named);
    // A cookie read or a script on that page is decided as before, and spends nothing.
    for method in ["Network.getAllCookies", "Runtime.evaluate"] {
        assert!(matches!(
            managed.decide(&facts(method, Some(origin), None)),
            RelayDecision::Hold { .. }
        ));
    }
    // A screenshot on another site, or a navigation to the page, is decided as before.
    let elsewhere = facts(
        "Page.captureScreenshot",
        Some("https://other.example.test"),
        None,
    );
    assert!(matches!(
        managed.decide(&elsewhere),
        RelayDecision::Hold { .. }
    ));
    let navigate = facts(
        "Page.navigate",
        None,
        Some("https://page-covered.example.test/"),
    );
    assert!(matches!(
        managed.decide(&navigate),
        RelayDecision::Hold { .. }
    ));
    assert_eq!(managed.authority.decided.len(), 4);
    // One screenshot on exactly that page is forwarded without asking, and spends the cover.
    let screenshot = facts("Page.captureScreenshot", Some(origin), None);
    let mut unmanaged = decider(&["block"]);
    assert!(matches!(
        unmanaged.decide(&screenshot),
        RelayDecision::Hold { .. }
    ));
    assert_eq!(managed.decide(&screenshot), RelayDecision::Forward);
    assert_eq!(managed.authority.decided.len(), 4);
    assert!(!crate::browser_relay_cover::take_page(origin));
}
