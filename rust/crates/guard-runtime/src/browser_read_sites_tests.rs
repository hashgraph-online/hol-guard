use super::*;

use guard_contracts::{BrowserMcpArtifactV1, McpToolArgumentsV1};
use serde_json::json;

use crate::mcp_tool_policy_grants::normalized_browser_intent;

const PAGE: &str = "https://docs.example.test/guide";

/// A session id no other test uses.
fn session() -> String {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).expect("random session");
    hex::encode(bytes)
}

fn subject(session: Option<&str>, tool: &str, arguments: Value) -> McpToolPolicySubjectV1 {
    let metadata = json!({
        "server_name": "playwright",
        "mcp_server_identity": {"identity_hash": "server-identity-example"},
        "mcp_tool_identity": {"schema_hash": "schema-text-example"},
    });
    McpToolPolicySubjectV1 {
        config: Map::new(),
        workspace: None,
        artifact: BrowserMcpArtifactV1 {
            name: "playwright".to_owned(),
            command: Some(tool.to_owned()),
            metadata: metadata.as_object().cloned().unwrap(),
        },
        artifact_type: "mcp_tool".to_owned(),
        artifact_id: format!("codex:project:playwright:{tool}"),
        harness: "codex".to_owned(),
        publisher: None,
        artifact_hash: "exact-hash".to_owned(),
        arguments: McpToolArgumentsV1::Mapping {
            entries: arguments
                .as_object()
                .cloned()
                .unwrap()
                .into_iter()
                .collect(),
        },
        extension: None,
        noise_session: session.map(str::to_owned),
    }
}

fn intent(subject: &McpToolPolicySubjectV1) -> Option<BrowserAutomationIntentV1> {
    normalized_browser_intent(&subject.artifact, &subject.arguments).expect("normalizes")
}

fn open(session: &str, url: &str) {
    let subject = subject(Some(session), "browser_navigate", json!({"url": url}));
    OpenedSite::of(&subject, intent(&subject).as_ref())
        .expect("a navigation in a session opens a site")
        .remember();
}

fn covered(subject: &McpToolPolicySubjectV1, risks: &[&str], page: Option<&str>) -> bool {
    let risks: Vec<String> = risks.iter().map(|risk| (*risk).to_owned()).collect();
    covers(subject, intent(subject).as_ref(), &risks, page)
}

fn navigates(session: &str, url: &str) -> bool {
    let subject = subject(Some(session), "browser_navigate", json!({"url": url}));
    covered(&subject, &["browser_navigation"], None)
}

#[test]
fn an_opened_site_is_read_again_without_a_review() {
    let session = session();
    assert!(!navigates(&session, PAGE));
    open(&session, PAGE);
    assert!(navigates(&session, PAGE));
    assert!(navigates(&session, "https://docs.example.test/api"));
    let snapshot = subject(Some(&session), "browser_snapshot", json!({}));
    assert!(covered(&snapshot, &["browser_inspection"], Some(PAGE)));
    let screenshot = subject(Some(&session), "browser_take_screenshot", json!({}));
    assert!(covered(&screenshot, &["browser_inspection"], Some(PAGE)));
}

#[test]
fn a_listed_site_does_not_cover_acting_on_it() {
    let session = session();
    open(&session, PAGE);
    let element = json!({"element": "Search box", "ref": "e4"});
    let click = subject(Some(&session), "browser_click", element.clone());
    assert!(!covered(&click, &["browser_interaction"], Some(PAGE)));
    let mut typed = element;
    typed["text"] = json!("hello");
    let typed = subject(Some(&session), "browser_type", typed);
    assert!(!covered(&typed, &["browser_interaction"], Some(PAGE)));
    let script = subject(
        Some(&session),
        "browser_evaluate",
        json!({"function": "() => document.title"}),
    );
    assert!(!covered(&script, &["browser_interaction"], Some(PAGE)));
}

#[test]
fn another_site_session_or_harness_still_asks() {
    let opened = session();
    open(&opened, PAGE);
    assert!(!navigates(&opened, "https://other.example.org/"));
    assert!(!navigates(&session(), PAGE));
    let mut elsewhere = subject(Some(&opened), "browser_navigate", json!({"url": PAGE}));
    elsewhere.harness = "cursor".to_owned();
    assert!(!covered(&elsewhere, &["browser_navigation"], None));
    let snapshot = subject(Some(&opened), "browser_snapshot", json!({}));
    let other = Some("https://other.example.org/");
    assert!(!covered(&snapshot, &["browser_inspection"], other));
    assert!(!covered(&snapshot, &["browser_inspection"], None));
}

#[test]
fn a_call_outside_any_session_lists_nothing() {
    for session in [None, Some("not-a-session")] {
        let subject = subject(session, "browser_navigate", json!({"url": PAGE}));
        assert!(OpenedSite::of(&subject, intent(&subject).as_ref()).is_none());
        assert!(!covered(&subject, &["browser_navigation"], None));
    }
}

#[test]
fn only_a_navigation_to_a_web_address_lists_a_site() {
    let session = session();
    let snapshot = subject(Some(&session), "browser_snapshot", json!({}));
    assert!(OpenedSite::of(&snapshot, intent(&snapshot).as_ref()).is_none());
    let file = subject(
        Some(&session),
        "browser_navigate",
        json!({"url": "file:///srv/report.html"}),
    );
    assert!(OpenedSite::of(&file, intent(&file).as_ref()).is_none());
}

#[test]
fn a_risk_no_site_grant_may_cover_still_asks() {
    let session = session();
    open(&session, PAGE);
    let subject = subject(Some(&session), "browser_navigate", json!({"url": PAGE}));
    assert!(!covered(
        &subject,
        &["browser_navigation", "browser_private_network"],
        None
    ));
}

fn site(url: &str) -> Site {
    Site::of(url).expect("a web site")
}

#[test]
fn a_site_is_its_registrable_domain_and_scheme() {
    let docs = site("https://docs.example.com/guide");
    assert!(docs.covers(&site("https://www.example.com:8443/")));
    assert!(!docs.covers(&site("http://docs.example.com/guide")));
    assert!(site("http://example.com/").covers(&docs));
    assert!(!docs.covers(&site("https://example.org/")));
    // A user name in the address is not the host.
    assert!(!docs.covers(&site("https://docs.example.com@example.org/")));
    assert_eq!(Site::of("about:blank"), None);
    // A host with no registrable domain is its exact origin, port included.
    let local = site("http://localhost:4173/");
    assert!(local.covers(&site("http://localhost:4173/cart")));
    assert!(!local.covers(&site("http://localhost:5173/")));
}

#[test]
fn the_list_drops_old_entries_and_old_sessions() {
    let mut sessions = Sessions::default();
    let now = Instant::now();
    let key = |index: usize| (format!("{index:032x}"), "codex".to_owned());
    sessions.add(&key(0), site(PAGE), now);
    assert!(sessions.covers(&key(0), &site(PAGE), now));
    assert!(!sessions.covers(&key(0), &site(PAGE), now + READ_TTL));
    for index in 1..=MAX_SESSIONS {
        sessions.add(&key(index), site(PAGE), now);
    }
    assert!(!sessions.covers(&key(0), &site(PAGE), now));
    assert_eq!(sessions.sites.len(), MAX_SESSIONS);
    for index in 0..=MAX_SITES_PER_SESSION {
        let url = format!("https://site-{index}.test/");
        sessions.add(&key(1), site(&url), now);
    }
    assert_eq!(sessions.sites[&key(1)].len(), MAX_SITES_PER_SESSION);
}

#[test]
fn a_public_visit_outlasts_the_read_list() {
    let mut sessions = Sessions::default();
    let now = Instant::now();
    let key = |index: usize| (format!("{index:032x}"), "codex".to_owned());
    sessions.add(&key(0), site(PAGE), now);
    assert!(sessions.opened_public(&key(0)));
    // Later local pages push the public site off the per-session list; the visit still counts.
    for index in 0..=MAX_SITES_PER_SESSION {
        let url = format!("http://localhost:{}/", 3000 + index);
        sessions.add(&key(0), site(&url), now + READ_TTL);
    }
    assert!(sessions.sites[&key(0)].iter().all(|(held, _)| !held.public));
    assert!(sessions.opened_public(&key(0)));
    assert!(!sessions.opened_public(&key(1)));
    // It leaves with its session.
    for index in 1..=MAX_SESSIONS {
        sessions.add(&key(index), site("http://localhost:3000/"), now);
    }
    assert!(!sessions.opened_public(&key(0)));
    assert!(sessions.public.len() <= MAX_SESSIONS);
}

#[test]
fn forgetting_the_history_empties_the_read_list_and_keeps_the_public_mark() {
    let key: Key = (session(), "codex".to_owned());
    let site = Site::of(PAGE).expect("site");
    let now = Instant::now();
    let mut sessions = Sessions::default();
    sessions.add(&key, site.clone(), now);
    sessions.forget_since(None);
    assert!(sessions.covers(&key, &site, now), "nothing was forgotten");
    sessions.forget_since(Some(1));
    assert!(!sessions.covers(&key, &site, now));
    assert!(sessions.opened_public(&key));
    sessions.add(&key, site.clone(), now);
    sessions.forget_since(Some(1));
    assert!(
        sessions.covers(&key, &site, now),
        "the same forget, seen again"
    );
}

#[test]
fn a_page_decided_before_a_forget_does_not_come_back_after_it() {
    let key: Key = (session(), "codex".to_owned());
    let site = Site::of(PAGE).expect("site");
    let now = Instant::now();
    let opened = |forgets| OpenedSite {
        key: key.clone(),
        site: site.clone(),
        forgets,
    };
    let mut sessions = Sessions::default();
    sessions.forget_since(Some(1));
    sessions.remember(&opened(None), now);
    assert!(!sessions.covers(&key, &site, now));
    assert!(sessions.opened_public(&key), "the public mark stays");
    sessions.remember(&opened(Some(1)), now);
    assert!(sessions.covers(&key, &site, now));
    // A late one takes away nothing opened since.
    sessions.remember(&opened(None), now);
    assert!(sessions.covers(&key, &site, now));
}
