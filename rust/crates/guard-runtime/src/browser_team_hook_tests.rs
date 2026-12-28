//! The team keys on the hook route, with the driver and the settings read from files as in use.

use std::path::PathBuf;

use guard_contracts::{
    PreToolActionTypeV1, PreToolActionV1, PreToolOperationV1, PRE_TOOL_ACTION_V1_SCHEMA,
};
use serde_json::json;

use super::*;

const HARNESS: &str = "claude-code";
const PINNED: &str = "@playwright/mcp@0.0.41";

struct Home(PathBuf);

impl Home {
    fn new(label: &str, driver: &[&str], settings: &str) -> Self {
        let home = std::env::temp_dir().join(format!(
            "hg-team-hook-{label}-{}-{}",
            std::process::id(),
            crate::unique_nanos::unique_nanos()
        ));
        std::fs::create_dir_all(home.join(".hol-guard")).unwrap();
        let home = home.canonicalize().unwrap();
        let entry = json!({"type": "stdio", "command": "npx", "args": driver});
        let state = json!({"mcpServers": {"playwright": entry}});
        std::fs::write(home.join(".claude.json"), state.to_string()).unwrap();
        std::fs::write(home.join(".hol-guard/config.toml"), settings).unwrap();
        Self(home)
    }

    fn decide(&self, tool: &str, input: Value, before: &str) -> PreToolResultV1 {
        self.decide_on("playwright", tool, input, before)
    }

    fn decide_on(&self, server: &str, tool: &str, input: Value, before: &str) -> PreToolResultV1 {
        let payload = json!({
            "hook_event_name": "PreToolUse",
            "session_id": "task",
            "cwd": self.0,
            "tool_name": format!("mcp__{server}__{tool}"),
            "tool_input": input,
        });
        let envelope = serde_json::from_value(json!({
            "schema": "guard-hook-envelope.v2",
            "harness": HARNESS,
            "event": "PreToolUse",
            "raw_payload": payload,
            "policy_generation": 1,
            "policy_snapshot": {},
            "source": {
                "cwd": self.0,
                "home_dir": self.0,
                "guard_home": self.0.join(".hol-guard"),
                "source_ref_external_allowed": false,
            },
        }))
        .unwrap();
        apply_to_envelope(&envelope, HARNESS, result(before))
    }

    fn opens(&self, address: &str, before: &str) -> PreToolResultV1 {
        self.decide("browser_navigate", json!({"url": address}), before)
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn result(action: &str) -> PreToolResultV1 {
    PreToolResultV1 {
        schema: "guard-pre-tool-result.v1".into(),
        version: 1,
        authority: "rust".into(),
        action: PreToolActionV1 {
            schema: PRE_TOOL_ACTION_V1_SCHEMA.into(),
            version: 1,
            harness: HARNESS.into(),
            event: "PreToolUse".into(),
            action_type: PreToolActionTypeV1::McpTool,
            operation: PreToolOperationV1::Call,
            bounded: true,
            sensitive_target: false,
        },
        decision: if action == "allow" { "allow" } else { "deny" }.into(),
        policy_action: action.into(),
        minimum_action: action.into(),
        reason_code: "native_test".into(),
        reason: "native test".into(),
        explicitly_benign: action == "allow",
        command_extensions: None,
        prompt_risk_classes: Vec::new(),
    }
}

fn blocked(result: &PreToolResultV1, code: &str) {
    assert_eq!(result.reason_code, code);
    assert_eq!(result.decision, "deny");
    assert_eq!(result.minimum_action, "block");
    assert_eq!(result.policy_action, "block");
    assert!(!result.explicitly_benign);
}

fn untouched(result: &PreToolResultV1) {
    assert_eq!(result.reason_code, "native_test", "{}", result.reason);
}

const PAGE: &str = "https://docs.example.com/start";

#[test]
fn a_blocked_site_is_refused_even_where_the_call_was_allowed() {
    let home = Home::new(
        "blocked",
        &["-y", PINNED, "--isolated"],
        "browser_blocked_sites = [\"example.com\"]\n",
    );
    for before in ["allow", "review", "require-reapproval"] {
        blocked(&home.opens(PAGE, before), "browser_team_site_blocked");
    }
    untouched(&home.opens("https://other.test/", "allow"));
    untouched(&home.opens(PAGE, "block"));
}

#[test]
fn the_own_browser_switch_reads_the_launch() {
    let settings = "browser_own_browser_allowed = false\n";
    let own = Home::new("own", &["-y", PINNED, "--extension"], settings);
    blocked(&own.opens(PAGE, "review"), "browser_team_own_browser_off");
    let throwaway = Home::new("throwaway", &["-y", PINNED, "--isolated"], settings);
    untouched(&throwaway.opens(PAGE, "review"));
}

#[test]
fn an_own_browser_with_no_guard_relay_is_refused_where_one_is_required() {
    let settings = "browser_relay_required = true\n";
    let own = Home::new("no-relay", &["-y", PINNED, "--extension"], settings);
    blocked(&own.opens(PAGE, "review"), "browser_team_relay_required");
    let throwaway = Home::new("no-need", &["-y", PINNED, "--isolated"], settings);
    untouched(&throwaway.opens(PAGE, "review"));
}

#[test]
fn only_an_exact_version_counts_as_pinned() {
    let settings = "browser_pinned_drivers_only = true\n";
    let pinned = Home::new("pinned", &["-y", PINNED, "--isolated"], settings);
    untouched(&pinned.opens(PAGE, "allow"));
    let alpha = ["-y", "@playwright/mcp@0.0.42-alpha.1", "--isolated"];
    untouched(&Home::new("alpha", &alpha, settings).opens(PAGE, "allow"));
    for (index, loose) in [
        "@playwright/mcp",
        "@playwright/mcp@latest",
        "@playwright/mcp@^0.0.41",
    ]
    .into_iter()
    .enumerate()
    {
        let label = format!("loose-{index}");
        let home = Home::new(&label, &["-y", loose, "--isolated"], settings);
        blocked(&home.opens(PAGE, "allow"), "browser_team_driver_not_pinned");
    }
}

#[test]
fn a_typed_password_is_refused_and_a_saved_one_is_not() {
    let settings = "browser_site_bound_passwords = true\n";
    let home = Home::new("typed", &["-y", PINNED, "--isolated"], settings);
    let types = |text: &str| {
        let input = json!({"element": "Password", "ref": "e1", "text": text});
        home.decide("browser_type", input, "review")
    };
    blocked(&types("example words"), "browser_team_password_not_saved");
    untouched(&types("{{guard:shop-login}}"));
}

#[test]
fn a_high_stakes_step_asks_again_and_a_routine_one_does_not() {
    let settings = "browser_high_stakes_always_ask = true\n";
    let home = Home::new("strict", &["-y", PINNED, "--isolated"], settings);
    let clicks = |element: &str, before: &str| {
        let input = json!({"element": element, "ref": "e1"});
        home.decide("browser_click", input, before)
    };
    for before in ["allow", "review"] {
        let asked = clicks("Pay now", before);
        assert_eq!(asked.minimum_action, "require-reapproval", "{before}");
        assert_eq!(asked.reason, ALWAYS_ASK);
        assert_eq!(asked.decision, "deny");
    }
    untouched(&clicks("Next page", "allow"));
    untouched(&clicks("Pay now", "sandbox-required"));
}

#[test]
fn unset_keys_change_nothing() {
    let home = Home::new("unset", &["-y", "@playwright/mcp", "--extension"], "");
    untouched(&home.opens(PAGE, "allow"));
}

#[test]
fn a_blocked_site_inside_a_batch_is_refused_like_the_step_alone() {
    let settings = "browser_blocked_sites = [\"bad.example.com\"]\n";
    let home = Home::new("batch", &["-y", PINNED], settings);
    let open =
        |site: &str| json!({"name": "navigate", "input": {"url": format!("https://{site}/")}});
    let read = json!({"name": "read_page", "input": {}});
    for server in ["Claude_Browser", "claude-in-chrome"] {
        let batch = |actions: Value| {
            home.decide_on(
                server,
                "browser_batch",
                json!({"actions": actions}),
                "review",
            )
        };
        let hidden = batch(json!([read, open("bad.example.com"), read]));
        assert_eq!(
            hidden.minimum_action, "block",
            "{server}: {}",
            hidden.reason
        );
        let nested =
            json!({"name": "browser_batch", "input": {"actions": [open("bad.example.com")]}});
        assert_eq!(batch(json!([read, nested])).minimum_action, "block");
        untouched(&batch(json!([read, open("docs.example.com"), read])));
        // A step past the limit is never read, so the blocked site in it cannot be looked for.
        let mut long = vec![read.clone(); 64];
        untouched(&batch(json!(long)));
        long.push(open("bad.example.com"));
        blocked(&batch(json!(long)), UNREAD_BATCH_CODE);
    }
}
