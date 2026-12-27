//! Prompt read grants recorded by the resident and read back by the sink.

use std::path::{Path, PathBuf};

use guard_command::contained_entry::{write, Gate};
use guard_contracts::{
    GuardHookEnvelopeV2, GuardHookSourceMetadataV2, GUARD_HOOK_ENVELOPE_V2_SCHEMA,
};
use serde_json::{json, Value};

use super::{granted, record};

struct Fixture {
    root: PathBuf,
    workspace: PathBuf,
    data: PathBuf,
    guard_home: PathBuf,
}

impl Fixture {
    fn new(name: &str, entry: bool) -> Self {
        let root =
            std::env::temp_dir().join(format!("guard-prompt-grants-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for directory in ["work/app", "data", "home", "guard"] {
            std::fs::create_dir_all(root.join(directory)).unwrap();
        }
        let root = root.canonicalize().unwrap();
        std::fs::write(root.join("data/report.csv"), "a,b\n").unwrap();
        let guard_home = root.join("guard");
        // Off is a recorded choice: a missing file is the platform default.
        let chosen = std::collections::BTreeSet::from(["claude-code".to_owned()]);
        let gate = if entry {
            Gate::new(chosen)
        } else {
            Gate::with_declined(Default::default(), chosen)
        };
        write(&guard_home, &gate.unwrap()).unwrap();
        Self {
            workspace: root.join("work/app"),
            data: root.join("data"),
            guard_home,
            root,
        }
    }

    fn envelope(&self, prompt: &str) -> GuardHookEnvelopeV2 {
        GuardHookEnvelopeV2 {
            schema: GUARD_HOOK_ENVELOPE_V2_SCHEMA.to_owned(),
            request_id: Some("prompt-grants".to_owned()),
            harness: "claude-code".to_owned(),
            event: "UserPromptSubmit".to_owned(),
            raw_payload: json!({
                "hook_event_name": "UserPromptSubmit",
                "prompt": prompt,
                "session_id": "sess-1",
            }),
            deadline_budget_ms: Some(100),
            policy_generation: 1,
            policy_snapshot: Value::Null,
            source: GuardHookSourceMetadataV2 {
                cwd: Some(self.workspace.to_str().unwrap().to_owned()),
                home_dir: self.root.join("home").to_str().unwrap().to_owned(),
                guard_home: self.guard_home.to_str().unwrap().to_owned(),
                source_ref_external_allowed: false,
                execution_environment: None,
            },
            recording_only: false,
            local_cli_rules: None,
            observe_local_cli: false,
            record_receipt: false,
            record_activity: false,
            post_tool_evidence_ack: false,
            record_pre_tool_activity: false,
            structured_output_config: None,
            containment_sink: None,
        }
    }

    fn submit(&self, prompt: &str, action: &str) {
        let envelope = self.envelope(prompt);
        record(
            &envelope,
            "claude-code",
            "UserPromptSubmit",
            &json!({"minimum_action": action}),
            Some(&self.guard_home),
        );
    }

    fn granted(&self, session: &str) -> Vec<String> {
        granted(
            &self.guard_home,
            "claude-code",
            &json!({"session_id": session}),
        )
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn text(path: &Path) -> String {
    path.to_str().unwrap().to_owned()
}

#[test]
fn an_allowed_prompt_grants_its_paths_to_its_own_session() {
    let fixture = Fixture::new("allowed", true);
    let report = fixture.data.join("report.csv");
    fixture.submit(&format!("Summarize {}.", report.display()), "allow");
    assert_eq!(fixture.granted("sess-1"), vec![text(&report)]);
    assert!(fixture.granted("sess-2").is_empty());
}

#[test]
fn nothing_is_granted_with_entry_off_or_for_a_prompt_guard_stopped() {
    let off = Fixture::new("entry-off", false);
    off.submit(
        &format!("Summarize {}", off.data.join("report.csv").display()),
        "allow",
    );
    assert!(off.granted("sess-1").is_empty());
    assert!(!off
        .guard_home
        .join(guard_command::contained_prompt_reads::GRANTS_DIR)
        .exists());
    let stopped = Fixture::new("stopped", true);
    for action in ["require-reapproval", "review", "block"] {
        stopped.submit(&format!("Summarize {}", stopped.data.display()), action);
    }
    assert!(stopped.granted("sess-1").is_empty());
}

fn broker_gate(guard_home: &Path, profile: &str) {
    let gate: guard_egress_broker::gate::Gate = serde_json::from_value(json!({
        "schema": guard_egress_broker::gate::GATE_SCHEMA,
        "harnesses": ["codex"],
        "profile": profile,
    }))
    .unwrap();
    guard_egress_broker::gate::write(guard_home, &gate).unwrap();
}

#[test]
fn the_strict_profile_shares_no_temporary_directory_across_calls() {
    let guard_home = tempfile::tempdir().unwrap();
    let session = format!("strict-tmp-{}", std::process::id());
    let payload = json!({"session_id": session});
    let payload = payload.as_object().unwrap();

    broker_gate(guard_home.path(), "standard");
    let (_, shared) = super::session_inputs(true, guard_home.path(), "codex", payload);
    assert!(shared.is_some(), "the standard profile shares one $TMPDIR");

    broker_gate(guard_home.path(), "strict");
    let (_, shared) = super::session_inputs(true, guard_home.path(), "codex", payload);
    assert_eq!(shared, None, "the strict profile shares none");
}
