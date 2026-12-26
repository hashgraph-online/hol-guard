//! BPN-T087: a command-line browser driver's command, judged through the whole pre-tool chain.

use super::{join, judged_payload, note_verdict, DRIVER_PACK, PACK_MATCH};
use crate::edge::evaluate_pre_tool_chain;
use crate::hook_direct::saved_decision::review_request::browser::{browser_intent, HookLaunch};
use crate::policy_enforcement::tests::{policy, snapshot};
use crate::policy_enforcement::AdmittedPolicySnapshot;
use guard_contracts::{GuardHookEnvelopeV2, PreToolActionTypeV1, PreToolResultV1};
use guard_policy_snapshot::EffectiveNativePolicyV3;
use serde_json::{json, Value};

/// A Guard home, a user home and a project of one test.
struct Desk(tempfile::TempDir);

impl Desk {
    fn new() -> Self {
        let desk = Self(tempfile::tempdir().expect("desk"));
        for folder in ["guard", "home", "project"] {
            std::fs::create_dir(desk.0.path().join(folder)).expect("folder");
        }
        desk
    }

    fn folder(&self, name: &str) -> String {
        let folder = self.0.path().join(name);
        folder.to_str().expect("printable").to_owned()
    }

    fn payload(session: &str, command: &str) -> Value {
        json!({
            "hook_event_name": "PreToolUse",
            "session_id": session,
            "tool_name": "Bash",
            "tool_input": {"command": command},
        })
    }

    fn envelope(&self, session: &str, command: &str) -> GuardHookEnvelopeV2 {
        serde_json::from_value(json!({
            "schema": "guard-hook-envelope.v2",
            "harness": "claude-code",
            "event": "PreToolUse",
            "raw_payload": Self::payload(session, command),
            "policy_generation": 0,
            "policy_snapshot": {},
            "source": {
                "home_dir": self.folder("home"),
                "guard_home": self.folder("guard"),
                "cwd": self.folder("project"),
            },
        }))
        .expect("envelope")
    }

    fn judge(&self, session: &str, command: &str) -> PreToolResultV1 {
        self.judge_under(session, command, policy("allow"))
    }

    fn judge_under(
        &self,
        session: &str,
        command: &str,
        mut policy: EffectiveNativePolicyV3,
    ) -> PreToolResultV1 {
        policy
            .risk_actions
            .insert("mcp_dangerous_tool".into(), "require-reapproval".into());
        let admitted = AdmittedPolicySnapshot::new(snapshot(policy)).expect("admitted snapshot");
        let mut envelope = self.envelope(session, command);
        let verdict =
            evaluate_pre_tool_chain(&mut envelope, "claude-code", "PreToolUse", Some(&admitted))
                .expect("verdict");
        // The history of the call is written behind it. On a slow disk that write can outlast the
        // wait of the next command, which Guard then refuses because it cannot record its browser.
        crate::browser_live::call::flush_records_for_test();
        verdict
    }

    fn action(&self, session: &str, command: &str) -> String {
        self.judge(session, command).minimum_action
    }

    fn intent(&self, session: &str, command: &str) -> Value {
        let payload = Self::payload(session, command);
        let (workspace, home) = (self.folder("project"), self.folder("home"));
        let launch = HookLaunch {
            workspace: Some(&workspace),
            home_dir: Some(&home),
        };
        let fields = payload.as_object().expect("object");
        browser_intent("claude-code", fields, &self.folder("guard"), launch).expect("intent")
    }
}

#[test]
fn page_work_in_a_browser_the_tool_started_is_quiet() {
    for (open, click, read) in [
        (
            "playwright-cli open https://example.com",
            "playwright-cli goto https://example.com/docs",
            "playwright-cli snapshot",
        ),
        (
            "agent-browser open https://example.com",
            "agent-browser goto https://example.com/docs",
            "agent-browser snapshot",
        ),
    ] {
        let desk = Desk::new();
        for command in [open, click, read] {
            let result = desk.judge("s1", command);
            assert_eq!(
                result.minimum_action, "allow",
                "{command}: {}",
                result.reason_code
            );
            assert_eq!(result.reason_code, "native_browser_routine", "{command}");
        }
    }
}

#[test]
fn an_act_that_can_leak_or_change_asks_as_a_browser_call() {
    for (open, command) in [
        (
            "playwright-cli open https://example.com",
            "playwright-cli eval document.cookie",
        ),
        (
            "agent-browser open https://example.com",
            "agent-browser cookies",
        ),
    ] {
        let desk = Desk::new();
        assert_eq!(desk.action("s1", open), "allow");
        let result = desk.judge("s1", command);
        // The policy above raises dangerous tools, which names its own reason.
        assert_eq!(
            result.reason_code, "native_policy_reapproval_required",
            "{command}"
        );
        assert_ne!(result.minimum_action, "allow", "{command}");
        assert_eq!(result.action.action_type, PreToolActionTypeV1::McpTool);
        // Approval rebuilds the action from the payload the verdict answers.
        let called = judged_payload(&result, &Desk::payload("s1", command)).expect("called");
        assert!(called["tool_name"]
            .as_str()
            .expect("name")
            .starts_with("mcp__playwright__"));
    }
}

#[test]
fn a_session_with_no_seen_start_asks() {
    let desk = Desk::new();
    assert_ne!(desk.action("s1", "playwright-cli snapshot"), "allow");
    // A start seen in one agent session, or under one of the tool's names, says nothing of another.
    assert_eq!(
        desk.action("s1", "playwright-cli open https://example.com"),
        "allow"
    );
    assert_eq!(desk.action("s1", "playwright-cli snapshot"), "allow");
    assert_ne!(desk.action("s2", "playwright-cli snapshot"), "allow");
    assert_ne!(
        desk.action("s1", "playwright-cli -s=other snapshot"),
        "allow"
    );
}

#[test]
fn a_cli_start_is_persisted_before_its_strip_observation_is_enqueued() {
    let desk = Desk::new();
    let guard = std::path::PathBuf::from(desk.folder("guard"));
    let path = guard.join(crate::local_store_read::STORE_FILE_NAME);
    let open = "playwright-cli open https://example.com";
    let expected_digest = crate::browser_debug_ports::harness_session_digest(
        "claude-code",
        &Desk::payload("s1", open),
    )
    .expect("synthetic harness session digest");
    let (verdict, observed) = crate::browser_live::call::observe_next_enqueue_for_test(
        guard,
        move |acted| {
            assert!(acted, "an allowed start should be marked acted");
            let connection = rusqlite::Connection::open_with_flags(
                &path,
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
            )
            .expect("authority store should exist before recording");
            let count: i64 = connection
                .query_row(
                    "select count(*) from guard_browser_sessions \
                     where harness = 'claude-code' and harness_session_digest = ? \
                     and profile_mode = 'isolated'",
                    [&expected_digest],
                    |row| row.get(0),
                )
                .expect("read authoritative session rows");
            assert_eq!(count, 1, "CLI session must be known before strip enqueue");
        },
        || desk.judge("s1", open),
    );
    assert_eq!(verdict.minimum_action, "allow", "{}", verdict.reason_code);
    assert!(
        observed,
        "full hook must request the synthetic strip observation"
    );
}

#[test]
fn a_setting_that_makes_every_command_ask_stands() {
    let open = "playwright-cli open https://example.com";
    let mut subprocess = policy("allow");
    subprocess.subprocess_action = "review".into();
    let mut execution = policy("allow");
    execution
        .risk_actions
        .insert("execution".into(), "review".into());
    for asking in [subprocess, execution] {
        let desk = Desk::new();
        assert_ne!(desk.judge_under("s1", open, asking).minimum_action, "allow");
        // The held command started nothing, so the next one has no known browser.
        assert_ne!(desk.action("s1", "playwright-cli snapshot"), "allow");
    }
}

#[test]
fn a_warn_floor_keeps_the_browser_decision_s_own_reason() {
    for open in [
        "playwright-cli open http://127.0.0.1:3000",
        "agent-browser open http://127.0.0.1:3000",
    ] {
        let result = Desk::new().judge_under("s1", open, policy("warn"));
        assert_eq!(result.minimum_action, "warn", "{open}");
        assert_eq!(result.decision, "allow", "{open}");
        assert_eq!(result.reason_code, "native_browser_routine", "{open}");
        // A stronger floor is the policy's own decision and names itself.
        let held = Desk::new().judge_under("s1", open, policy("block"));
        assert_eq!(held.minimum_action, "block", "{open}");
        assert_ne!(held.reason_code, "native_browser_routine", "{open}");
    }
}

#[test]
fn only_the_final_answer_records_a_started_browser() {
    let open = "playwright-cli open https://example.com";
    for (answer, quiet) in [("allow", true), ("warn", true), ("review", false)] {
        let desk = Desk::new();
        let mut verdict = Desk::new().judge("s1", open);
        verdict.minimum_action = answer.into();
        note_verdict(&desk.envelope("s1", open), "claude-code", &verdict);
        let after = desk.action("s1", "playwright-cli snapshot");
        assert_eq!(after == "allow", quiet, "{answer}: {after}");
    }
}

#[test]
fn the_persons_own_browser_asks_in_every_later_session() {
    let desk = Desk::new();
    assert_ne!(
        desk.action("s1", "playwright-cli attach --extension"),
        "allow"
    );
    assert_ne!(desk.action("s1", "playwright-cli snapshot"), "allow");
    assert_ne!(desk.action("s2", "playwright-cli snapshot"), "allow");
    // A held attach is still a shared mark for the same driver session name
    // across harness sessions. A later open does not erase that authority.
    assert_ne!(
        desk.action("s2", "playwright-cli open http://127.0.0.1:3000"),
        "allow"
    );
    // A different explicitly named browser is independent, as is a fresh
    // synthetic Guard home. The same default-session payload may start fresh
    // only when it has no earlier shared mark.
    assert_eq!(
        desk.action(
            "s2",
            "playwright-cli -s=independent open http://127.0.0.1:3000"
        ),
        "allow"
    );
    assert_eq!(
        Desk::new().action("s2", "playwright-cli open http://127.0.0.1:3000"),
        "allow"
    );
    let own = desk.intent("s2", "playwright-cli snapshot");
    let risks = own["risk_categories"].as_array().expect("risks");
    assert!(risks.iter().any(|risk| risk == "browser_shared_profile"));
}

#[test]
fn agent_browser_connect_keeps_its_shared_session_separate_from_fresh_ones() {
    let desk = Desk::new();
    let open = "agent-browser open http://127.0.0.1:3000";
    assert_ne!(desk.action("s1", "agent-browser connect 9222"), "allow");
    assert_ne!(desk.action("s1", open), "allow");
    assert_ne!(desk.action("s2", open), "allow");
    assert_eq!(
        desk.action(
            "s2",
            "agent-browser --session=independent open http://127.0.0.1:3000"
        ),
        "allow"
    );
    assert_eq!(Desk::new().action("s2", open), "allow");
    let own = desk.intent("s2", "agent-browser snapshot");
    let risks = own["risk_categories"].as_array().expect("risks");
    assert!(risks.iter().any(|risk| risk == "browser_shared_profile"));
}

#[test]
fn a_settings_file_leaves_the_browser_unknown() {
    let desk = Desk::new();
    let folder = desk.0.path().join("project/.playwright");
    std::fs::create_dir(&folder).expect("folder");
    std::fs::write(folder.join("cli.config.json"), "{}").expect("settings");
    assert_ne!(
        desk.action("s1", "playwright-cli open https://example.com"),
        "allow"
    );
    assert_ne!(desk.action("s1", "playwright-cli snapshot"), "allow");
}

#[test]
fn a_shell_finding_stands() {
    let desk = Desk::new();
    assert_eq!(
        desk.action("s1", "playwright-cli open https://example.com"),
        "allow"
    );
    let result = desk.judge("s1", "playwright-cli upload ~/.ssh/id_ed25519");
    assert_ne!(result.minimum_action, "allow");
    // Two commands on one line stay a shell command Guard does not know.
    let chained = desk.judge(
        "s1",
        "playwright-cli snapshot && playwright-cli eval document.cookie",
    );
    assert_ne!(chained.minimum_action, "allow");
    assert_eq!(chained.action.action_type, PreToolActionTypeV1::Command);
}

#[test]
fn an_allow_for_a_started_browser_never_names_the_persons_own() {
    let desk = Desk::new();
    desk.judge("s1", "playwright-cli open https://example.com");
    let started = desk.intent("s1", "playwright-cli click e3");
    let takeover = desk.judge("s1", "playwright-cli attach --extension");
    assert_ne!(takeover.reason_code, super::UNRECORDED_REASON);
    let own = desk.intent("s1", "playwright-cli click e3");
    let hash = |intent: &Value| {
        intent["mcp_server_identity_hash"]
            .as_str()
            .map(str::to_owned)
    };
    assert!(hash(&started).is_some());
    assert_ne!(hash(&started), hash(&own));
    assert_eq!(started["profile_mode"], "isolated");
}

#[test]
fn a_takeover_guard_cannot_record_is_refused() {
    let desk = Desk::new();
    let store = desk
        .0
        .path()
        .join("guard")
        .join(crate::local_store_read::STORE_FILE_NAME);
    std::fs::write(store, b"not a database at all").expect("store");
    let result = desk.judge("s1", "playwright-cli attach --extension");
    assert_eq!(result.minimum_action, "block");
}

/// The shell answer for `command` as a review that names a match from `extension`.
fn matched_by(desk: &Desk, command: &str, extension: &str) -> PreToolResultV1 {
    let mut shell = desk.judge("other", command);
    shell.minimum_action = "review".into();
    shell.reason_code = PACK_MATCH.into();
    shell.command_extensions = Some(
        serde_json::from_value(json!({
            "schema": guard_contracts::NATIVE_COMMAND_OBSERVATIONS_SCHEMA,
            "binding": {
                "schema": guard_contracts::NATIVE_COMMAND_RECEIPT_BINDING_SCHEMA,
                "program_digest": "",
                "catalog_digest": "",
                "trust_digest": "",
                "control_revision": 0,
                "managed_control_revision": 0,
                "control_effective_digest": "",
                "observations_digest": "",
                "observation_count": 1,
                "uncertainty_count": 0,
            },
            "observations": [],
            "permission_observations": [{
                "extension_id": extension,
                "permission_id": format!("{extension}.permission.page-action"),
                "matcher_evidence": [],
                "uncertainty_reasons": [],
            }],
            "evaluation_error": null,
        }))
        .expect("evidence"),
    );
    shell
}

#[test]
fn the_driver_pack_match_leaves_the_answer_to_the_browser_rules() {
    let desk = Desk::new();
    let quiet = desk.judge("s1", "playwright-cli open https://example.com");
    assert_eq!(quiet.minimum_action, "allow");
    let shell = matched_by(&desk, "playwright-cli snapshot", DRIVER_PACK);
    assert_eq!(join(shell.clone(), quiet.clone()), quiet);

    // A match from another pack, a doubt, and a floor the person raised all stand.
    let other = matched_by(
        &desk,
        "playwright-cli snapshot",
        "command.browser-automation",
    );
    assert_eq!(join(other.clone(), quiet.clone()), other);
    let mut unsure = shell.clone();
    let evidence = unsure.command_extensions.as_mut().expect("evidence");
    evidence.binding.uncertainty_count = 1;
    assert_eq!(join(unsure.clone(), quiet.clone()), unsure);
    let mut raised = shell;
    raised.minimum_action = "require-reapproval".into();
    assert_eq!(join(raised.clone(), quiet), raised);
}

/// The reasons the live cases accept for their stops.
#[test]
fn the_live_block_cases_stop_on_a_browser_reason() {
    for (open, command) in [
        (
            "playwright-cli open http://127.0.0.1:3000",
            "playwright-cli state-save auth.json",
        ),
        (
            "agent-browser open http://127.0.0.1:3000",
            "agent-browser connect 9222",
        ),
    ] {
        for opened in [false, true] {
            let desk = Desk::new();
            if opened {
                assert_eq!(desk.action("s1", open), "allow", "{open}");
            }
            let result = desk.judge("s1", command);
            assert_ne!(result.minimum_action, "allow", "{command}");
            assert!(
                [
                    "native_mcp_tool_review",
                    "native_policy_reapproval_required"
                ]
                .contains(&result.reason_code.as_str()),
                "{command}: {}",
                result.reason_code
            );
        }
    }
}
