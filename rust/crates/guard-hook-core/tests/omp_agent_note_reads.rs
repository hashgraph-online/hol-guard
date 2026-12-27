//! PostToolUse review of reads from the agent plan and memory folders. The
//! PreToolUse read allowance admits the notes, data and scripts kept there;
//! the source check must accept the same files, or every admitted read ends in
//! a withheld output.
#![cfg(unix)]

#[path = "../../../test_support/unique_nanos.rs"]
mod unique_nanos;

use guard_contracts::NativeHookRequestV1;
use guard_hook_core::review_post_tool;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

struct TestRoot(PathBuf);

impl TestRoot {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!(
            "guard-agent-note-read-{}-{}",
            std::process::id(),
            crate::unique_nanos::unique_nanos()
        ));
        std::fs::create_dir(&root).unwrap();
        Self(root.canonicalize().unwrap())
    }
}

impl Drop for TestRoot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn review(home: &Path, relative: &str, content: &str) -> (String, String) {
    let workspace = home.join("workspace");
    std::fs::create_dir_all(&workspace).unwrap();
    let file = home.join(relative);
    std::fs::create_dir_all(file.parent().unwrap()).unwrap();
    std::fs::write(&file, content).unwrap();
    // OMP's read tool drops the file's final newline.
    let output = content.strip_suffix('\n').unwrap_or(content);
    let target = file.to_string_lossy().into_owned();
    let request = NativeHookRequestV1 {
        protocol_version: 1,
        request_id: Some("agent-note-read".into()),
        harness: "omp".into(),
        event_name: "PostToolUse".into(),
        payload: json!({
            "tool_name": "read", "tool_input": {"path": target},
            "tool_response": output,
            "guard_source_ref": {"version": 1, "kind": "source_file",
                "path": target, "tool_input_path": target,
                "output_sha256": format!("{:x}", Sha256::digest(output.as_bytes())),
                "output_chars": output.chars().count()}
        }),
        cwd: Some(workspace.to_string_lossy().into()),
        home_dir: home.to_string_lossy().into(),
        guard_home: home.join("guard").to_string_lossy().into(),
        source_ref_external_allowed: true,
        observe_mode: false,
        deadline_budget_ms: Some(750),
    };
    let result = review_post_tool(&request);
    (result.reason_code, result.model_output_action)
}

#[test]
fn plan_evidence_data_and_scripts_keep_their_original_output() {
    let root = TestRoot::new();
    for (relative, content) in [
        (
            ".codex/plans/evidence/run-1/summary.json",
            "{\"cases\": []}\n",
        ),
        (
            ".codex/plans/evidence/run-1/cohort.sql",
            "select id from cohort where week = 1;\n",
        ),
        (
            ".codex/plans/evidence/run-1/reach.mjs",
            "export const reach = (rows) => rows.length;\n",
        ),
        (".codex/memories/rollout.txt", "Ship after review.\n"),
        (".claude/plans/notes.yaml", "step: verify\n"),
        (".grok/memory-v2/facts.csv", "name,value\nruns,3\n"),
        // A folder named for the service a plan works on, as the PreToolUse
        // allowance reads it: only the file's own name is screened.
        (
            ".codex/plans/auth-service/run.py",
            "print(\"collect evidence\")\n",
        ),
    ] {
        let (reason, action) = review(&root.0, relative, content);
        assert_eq!(reason, "source_full_scan_allow", "{relative}");
        assert_eq!(action, "allow_original", "{relative}");
    }
}

#[test]
fn skill_docs_reach_the_full_scan_but_other_hidden_files_stay_withheld() {
    let root = TestRoot::new();
    for agent in [".agents", ".claude", ".codex"] {
        for leaf in ["SKILL.md", "guides/usage.md"] {
            let path = format!("workspace/{agent}/skills/example/{leaf}");
            let (reason, action) = review(&root.0, &path, "Read the guide.\n");
            assert_eq!(reason, "source_full_scan_allow", "{path}");
            assert_eq!(action, "allow_original");
        }
    }
    for path in [
        "workspace/.claude/skills/example/.private/note.md",
        "workspace/.claude/skills/example/data.db",
        "workspace/.claude/skills/example/credentials.md",
        "workspace/.claude/skills/guide.md",
    ] {
        assert_ne!(
            review(&root.0, path, "sample").1,
            "allow_original",
            "{path}"
        );
    }
    let secret = format!("{}{}", ["gh", "p_"].concat(), "c".repeat(30));
    let (reason, action) = review(
        &root.0,
        "workspace/.agents/skills/example/SKILL.md",
        &secret,
    );
    assert_eq!(reason, "source_secret_match");
    assert_ne!(action, "allow_original");
}

#[test]
fn plan_files_outside_the_note_formats_stay_withheld() {
    let root = TestRoot::new();
    for relative in [
        ".codex/plans/evidence/run-1/agent.log",
        ".codex/plans/evidence/run-1/session.jsonl",
        ".codex/plans/evidence/run-1/settings.toml",
        ".codex/plans/secrets/collect.py",
        ".codex/plans/.hidden/summary.json",
        ".agent/artifacts/summary.json",
    ] {
        let (_, action) = review(&root.0, relative, "plain text\n");
        assert_ne!(action, "allow_original", "{relative}");
    }
}

#[test]
fn a_secret_in_a_plan_script_is_still_caught() {
    let root = TestRoot::new();
    let token = format!("{}{}", ["gh", "p_"].concat(), "c".repeat(30));
    let (reason, action) = review(
        &root.0,
        ".codex/plans/evidence/run-1/reach.mjs",
        &format!("const auth = '{token}';\n"),
    );
    assert_eq!(reason, "source_secret_match");
    assert_ne!(action, "allow_original");
}
