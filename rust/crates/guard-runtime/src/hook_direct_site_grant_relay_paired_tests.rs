//! BPN-T004: a click or typing that names no page goes to the relay once one is proven on its path.

use super::super::super::{hand_over_allowed, site_selectors};
use super::*;
use crate::hook_direct::saved_decision::review_request::browser::hook_server_identity_hash;
use crate::relay_session_handoff::{call_digest, pair_allowed};

const ALLOWED: &[u8] = br#"{"result":{"minimum_action":"allow"}}"#;
const REVIEWED: &[u8] = br#"{"result":{"minimum_action":"review"}}"#;

struct Lane {
    home: String,
    workspace: String,
    _connection: Connection,
}

impl Lane {
    fn new(name: &str) -> Self {
        let (path, connection) = local_store(name);
        let home = path.parent().unwrap().to_str().unwrap().to_owned();
        declare_relayed(Path::new(&home), &home);
        Self {
            home,
            workspace: workspace(name),
            _connection: connection,
        }
    }

    fn make(&self, tool: &str, input: Value) -> Call {
        Call {
            payload: call(tool, input),
            home: self.home.clone(),
            workspace: self.workspace.clone(),
        }
    }

    fn click(&self) -> Call {
        self.make(
            "browser_click",
            json!({"element": "Next page", "target": "e4"}),
        )
    }

    fn launch(&self) -> HookLaunch<'_> {
        HookLaunch {
            workspace: Some(&self.workspace),
            home_dir: Some(&self.home),
        }
    }

    /// The hook's step after the policy decided an opening navigation, then the relay's after it
    /// allowed the same call.
    fn open(&self, edge: &[u8], relay_runs: bool) {
        let input = json!({"url": "https://docs.example.test/guide"});
        let navigate = self.make("browser_navigate", input.clone());
        hand_over_allowed(HARNESS, &navigate.payload, &self.home, self.launch(), edge);
        if relay_runs {
            let server = hook_server_identity_hash(HARNESS, "playwright");
            let arguments = input.as_object().unwrap();
            let digest = call_digest(HARNESS, &server, "browser_navigate", arguments).unwrap();
            pair_allowed(Path::new(&self.home), &digest, "relay-a", &server);
        }
    }
}

#[test]
fn a_click_is_left_to_the_relay_only_once_a_relay_decided_a_call_of_the_session() {
    let lane = Lane::new("relay-paired-click");
    let typing = lane.make(
        "browser_type",
        json!({"element": "Search", "ref": "e2", "text": "blue shoes"}),
    );
    // The settings name the relay, but the harness was not restarted: the driver runs directly.
    assert!(!lane.click().selectors().relay);
    lane.open(ALLOWED, false);
    assert!(!lane.click().selectors().relay);
    // A navigation the policy sent to review hands nothing over.
    let held = Lane::new("relay-paired-held");
    held.open(REVIEWED, true);
    assert!(!held.click().selectors().relay);

    lane.open(ALLOWED, true);
    assert!(lane.click().selectors().relay);
    assert!(typing.selectors().relay);
    assert!(lane.make("browser_snapshot", json!({})).selectors().relay);

    // Another harness session has no relay of its own yet.
    let mut other = lane.click();
    other
        .payload
        .insert("session_id".to_owned(), json!("another-session"));
    assert!(!other.selectors().relay);
    // A script keeps its review, and so does every call once the relay is out of the settings.
    let script = json!({"function": "() => document.title"});
    assert!(!lane.make("browser_evaluate", script).selectors().relay);
    declare(Path::new(&lane.home), "npx", &["@playwright/mcp"]);
    assert!(!lane.click().selectors().relay);
}

#[test]
fn a_click_left_to_the_relay_is_not_the_users_approval() {
    let lane = Lane::new("relay-paired-admission");
    let click = lane.click();
    let admitted =
        || approved_call_admitted(HARNESS, &click.payload, &lane.home, lane.launch()).is_some();
    assert!(admitted(), "the hook asked, so the user approved the click");
    lane.open(ALLOWED, true);
    assert!(!admitted());
}

#[test]
fn a_call_the_hook_keeps_is_handed_over_once_approved() {
    let lane = Lane::new("relay-paired-kept");
    lane.open(ALLOWED, true);
    // No site grant covers a script, so the hook asks about it in a paired session too.
    let script = lane.make(
        "browser_evaluate",
        json!({"function": "() => document.title"}),
    );
    assert!(!script.selectors().relay);
    assert!(
        approved_call_admitted(HARNESS, &script.payload, &lane.home, lane.launch()).is_some(),
        "the user approved the script, so the relay does not ask again"
    );
}

#[test]
fn the_shipped_reapproval_of_a_click_is_left_to_the_paired_relay() {
    let lane = Lane::new("relay-paired-shipped");
    let click = lane.click();
    let mut shipped = review();
    shipped.insert("minimum_action".to_owned(), json!("require-reapproval"));
    shipped.insert(
        "reason_code".to_owned(),
        json!("native_browser_reapproval_required"),
    );
    let relayed = |result: &Object| {
        site_selectors(HARNESS, &click.payload, &lane.home, lane.launch(), result).relay
    };
    assert!(!relayed(&shipped), "no relay is on this session's path yet");
    lane.open(ALLOWED, true);
    assert!(relayed(&shipped));
    // Any other reapproval stays with the hook.
    for code in [
        "native_mcp_tool_review",
        "native_policy_reapproval_required",
    ] {
        shipped.insert("reason_code".to_owned(), json!(code));
        assert!(!relayed(&shipped), "{code}");
    }
}

#[test]
fn a_task_for_the_tools_own_agent_is_left_to_the_paired_relay() {
    let lane = Lane::new("relay-paired-task");
    // The same relayed launch, for the driver that has such a tool.
    let config = Path::new(&lane.home).join(".codex/config.toml");
    let text = std::fs::read_to_string(&config).unwrap();
    let text = text
        .replace("@playwright/mcp", "browser-use")
        .replace("playwright", "browser-use");
    std::fs::write(&config, &text).unwrap();
    let make = |tool: &str, input: Value| {
        let mut call = lane.make(tool, input);
        call.payload.insert(
            "tool_name".to_owned(),
            json!(format!("mcp__browser-use__{tool}")),
        );
        call
    };
    let task = || {
        make(
            "retry_with_browser_use_agent",
            json!({"task": "Sort the list"}),
        )
    };
    assert!(!task().selectors().relay, "no relay is on the path yet");

    let input = json!({"url": "https://docs.example.test/guide"});
    let navigate = make("browser_navigate", input.clone());
    hand_over_allowed(
        HARNESS,
        &navigate.payload,
        &lane.home,
        lane.launch(),
        ALLOWED,
    );
    let server = hook_server_identity_hash(HARNESS, "browser-use");
    let digest = call_digest(
        HARNESS,
        &server,
        "browser_navigate",
        input.as_object().unwrap(),
    )
    .unwrap();
    pair_allowed(Path::new(&lane.home), &digest, "relay-a", &server);

    let chosen = task().selectors();
    assert!(chosen.relay && chosen.grant.is_empty());
    // Leaving it to the relay is not the user's approval of the task.
    assert!(approved_call_admitted(HARNESS, &task().payload, &lane.home, lane.launch()).is_none());
    // A launch without the relay keeps the hook's review, and so does the person's own browser.
    declare(Path::new(&lane.home), "npx", &["@playwright/mcp"]);
    assert!(!task().selectors().relay);
    let intent = json!({"intent": "browser.privileged", "verb": "delegate"});
    let risks = |names: &[&str]| -> Vec<String> { names.iter().map(|n| (*n).to_owned()).collect() };
    assert!(pageless_task(&intent, &risks(&["browser_privileged"])));
    assert!(!pageless_task(
        &intent,
        &risks(&["browser_privileged", "browser_shared_profile"])
    ));
    let script = json!({"intent": "browser.privileged", "verb": "evaluate"});
    assert!(!pageless_task(&script, &risks(&["browser_privileged"])));
}

/// SBP-T056: the hook sees the session begin and what the agent reads, the relay sees the click.
/// Only the stored pair of the two names joins them.
#[test]
fn a_session_the_hook_saw_begin_is_clean_for_the_relay_paired_with_it_until_it_ends() {
    const CHAT: &str = "relay-paired-clean-session";
    const RELAY: &str = "relay-paired-clean-relay";
    let lane = Lane::new("relay-paired-clean");
    let may_click = || {
        crate::browser_leak::relay::Relayed::new(
            &lane.home,
            Some(RELAY),
            "playwright",
            "browser_click",
            &json!({"element": "Menu", "target": "e4"}),
            Some("https://docs.example.test/guide"),
        )
        .expect("a browser call")
        .in_a_clean_session()
    };
    let start = json!({"session_id": CHAT, "source": "startup"});
    let start = start.as_object().unwrap();
    crate::browser_leak::clean::on_lifecycle_event(HARNESS, "SessionStart", start);
    // The relay's session exists and knows nothing of a start: nothing joins the two yet.
    let relay = crate::browser_grant_scope::session_ref_digest(Some(RELAY)).unwrap();
    crate::browser_leak::with_session(&relay, |_| ());
    assert!(!may_click());

    let input = json!({"url": "https://docs.example.test/guide"});
    let mut navigate = lane.make("browser_navigate", input.clone());
    let chat = json!(CHAT);
    navigate.payload.insert("session_id".to_owned(), chat);
    let payload = &navigate.payload;
    hand_over_allowed(HARNESS, payload, &lane.home, lane.launch(), ALLOWED);
    let server = hook_server_identity_hash(HARNESS, "playwright");
    let arguments = input.as_object().unwrap();
    let digest = call_digest(HARNESS, &server, "browser_navigate", arguments).unwrap();
    pair_allowed(Path::new(&lane.home), &digest, RELAY, &server);
    assert!(may_click());

    // What the hook learns afterwards ends it for the relay as well.
    let hook = json!({ "session_id": CHAT });
    let hook = crate::browser_leak::hook::session_key(HARNESS, &hook).unwrap();
    crate::browser_leak::with_session(&hook, crate::browser_leak::clean::end_of);
    assert!(!may_click());
}

#[test]
fn a_call_to_the_person_is_left_only_to_a_relay_that_lists_the_tool() {
    let lane = Lane::new("relay-paired-person");
    let call = || lane.make("guard_ask_person", json!({"reason": "second-factor"}));
    let offer = |relay: &str| {
        let store = crate::browser_live::open(Path::new(&lane.home)).unwrap();
        let now = crate::browser_live::now_unix();
        // A relay writes its offer under the name every live row of its session has.
        let key = crate::browser_grant_scope::session_ref_digest(Some(relay)).unwrap();
        crate::browser_live::turn::offer_tool(&store.connection, &key, now).unwrap();
    };
    // A relay that never answered this session may run a browser it did not start.
    offer("relay-a");
    assert!(!call().selectors().relay);
    lane.open(ALLOWED, true);
    assert!(call().selectors().relay);

    // Text of the agent's own, a reason Guard does not know and a tool that only sounds like it
    // keep the hook's review.
    for (tool, arguments) in [
        ("guard_ask_person", json!({"reason": "press allow for me"})),
        (
            "guard_ask_person",
            json!({"reason": "passkey", "note": "press allow"}),
        ),
        ("guard_ask_person", json!({})),
        ("guard_ask_person_now", json!({"reason": "passkey"})),
    ] {
        assert!(!lane.make(tool, arguments).selectors().relay, "{tool}");
    }
    let mut other = call();
    let session = json!("another-session");
    other.payload.insert("session_id".to_owned(), session);
    assert!(!other.selectors().relay);
    declare(Path::new(&lane.home), "npx", &["@playwright/mcp"]);
    assert!(!call().selectors().relay);

    // Paired, but with a browser Guard did not start: the relay does not list the tool.
    let attached = Lane::new("relay-paired-attached");
    attached.open(ALLOWED, true);
    let call = attached.make("guard_ask_person", json!({"reason": "second-factor"}));
    assert!(!call.selectors().relay);
}

/// The resident, asked the way the daemon asks it when the direct lane passes a call on.
struct Resident {
    store: crate::policy_store::PolicySnapshotStore,
    snapshot: Value,
}

impl Resident {
    fn new(lane: &Lane) -> Self {
        use crate::policy_store::tests::{install_test_key, signed_snapshot};
        let home = Path::new(&lane.home);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(home, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let key = install_test_key(home, 41);
        let store = crate::policy_store::PolicySnapshotStore::new(home, &"a".repeat(64)).unwrap();
        let snapshot = serde_json::to_value(signed_snapshot(1, &key, home)).unwrap();
        let schema = guard_policy_snapshot::POLICY_SNAPSHOT_PUSH_SCHEMA;
        store
            .push(&json!({"schema": schema, "snapshot": snapshot}))
            .unwrap();
        Self { store, snapshot }
    }

    /// The action the resident answered for `call`.
    fn answer(&self, lane: &Lane, call: &Call, event: &str, recording_only: bool) -> String {
        let mut payload = call.payload.clone();
        payload.insert("hook_event_name".to_owned(), json!(event));
        let envelope = json!({
            "schema": guard_contracts::GUARD_HOOK_ENVELOPE_V2_SCHEMA,
            "request_id": "daemon-route",
            "harness": HARNESS,
            "event": event,
            "raw_payload": payload,
            "deadline_budget_ms": 5000,
            "policy_generation": 1,
            "policy_snapshot": self.snapshot,
            "source": {
                "cwd": lane.workspace,
                "home_dir": lane.home,
                "guard_home": lane.home,
                "source_ref_external_allowed": false,
            },
            "recording_only": recording_only,
        });
        let answer = crate::resident_ops::evaluate_resident_bytes(
            &serde_json::to_vec(&envelope).unwrap(),
            Some(&self.store),
        )
        .unwrap();
        let answer: Value = serde_json::from_slice(&answer).unwrap();
        let action = answer.pointer("/result/minimum_action");
        action.and_then(Value::as_str).unwrap_or("none").to_owned()
    }
}

/// The relay's step after it allowed the opening navigation of `lane`.
fn relay_opened(lane: &Lane, input: &Value) {
    let server = hook_server_identity_hash(HARNESS, "playwright");
    let arguments = input.as_object().unwrap();
    let digest = call_digest(HARNESS, &server, "browser_navigate", arguments).unwrap();
    pair_allowed(Path::new(&lane.home), &digest, "relay-a", &server);
}

#[test]
fn a_session_the_daemon_answers_pairs_as_one_the_direct_lane_answers() {
    let input = json!({"url": "https://docs.example.test/guide"});
    let paired = |name: &str, relayed: bool, event: &str, recording_only: bool| {
        let lane = Lane::new(name);
        if !relayed {
            declare(Path::new(&lane.home), "npx", &["@playwright/mcp"]);
        }
        let resident = Resident::new(&lane);
        let navigate = lane.make("browser_navigate", input.clone());
        let action = resident.answer(&lane, &navigate, event, recording_only);
        relay_opened(&lane, &input);
        // The launch is put back, so the click tells only whether the session was handed over.
        declare_relayed(Path::new(&lane.home), &lane.home);
        (action, lane.click().selectors().relay)
    };
    let (action, relay) = paired("relay-daemon-open", true, "PreToolUse", false);
    assert!(matches!(action.as_str(), "allow" | "warn"), "{action}");
    assert!(
        relay,
        "the click is asked about, although a relay decides it"
    );

    // Watch decides nothing, a finished call opens nothing, and a driver Guard does not start has
    // no relay to hand the session to.
    assert!(!paired("relay-daemon-watch", true, "PreToolUse", true).1);
    assert!(!paired("relay-daemon-after", true, "PostToolUse", false).1);
    assert!(!paired("relay-daemon-direct", false, "PreToolUse", false).1);
}

#[test]
fn a_navigation_the_daemon_sends_to_review_hands_nothing_over() {
    let lane = Lane::new("relay-daemon-held");
    let resident = Resident::new(&lane);
    let input = json!({"url": "file:///etc/hosts"});
    let navigate = lane.make("browser_navigate", input.clone());
    let action = resident.answer(&lane, &navigate, "PreToolUse", false);
    assert!(!matches!(action.as_str(), "allow" | "warn"), "{action}");
    relay_opened(&lane, &input);
    assert!(!lane.click().selectors().relay);
}
