//! The same notes with command extensions enabled, the way an installed Guard
//! runs. Extensions read a command only once its redirects are taken off, so a
//! folder made beside the note it holds must still leave a command they can
//! model.

use super::*;
use crate::git_helper_fixture::github_controls;

fn decision(f: &Fixture, harness: &str, command: &str) -> (String, String) {
    let result = evaluate_pre_tool_envelope_with_context(
        harness,
        "PreToolUse",
        &json!({"tool_name": "bash", "tool_input": {"command": command}}),
        Some(&github_controls("enabled")),
        None,
        f.home.to_str(),
        f.workspace.to_str(),
    );
    (result.minimum_action, result.reason_code)
}

#[test]
fn a_plan_folder_is_made_and_its_first_note_filed_in_one_line() {
    let f = fixture("controls-folder");
    let home = f.home.display();
    for harness in ["codex", "omp", "claude-code"] {
        for command in [
            "mkdir -p ~/.codex/plans/acme-launch".to_owned(),
            "mkdir -p ~/.codex/plans/acme-launch && echo done > ~/.codex/plans/acme-launch/notes.md"
                .to_owned(),
            "mkdir -p ~/.claude/plans/acme-launch; printf '%s\\n' done >> ~/.claude/plans/acme-launch/notes.md"
                .to_owned(),
            format!(
                "mkdir -p {home}/.codex/plans/acme-launch && echo done > {home}/.codex/plans/acme-launch/notes.md"
            ),
            "mkdir -p ~/.codex/plans/acme-launch && cat > ~/.codex/plans/acme-launch/notes.md <<'EOF'\n# Closeout\n- done\nEOF"
                .to_owned(),
        ] {
            let (action, reason) = decision(&f, harness, &command);
            assert_eq!(action, "allow", "{harness}: {command} => {reason}");
        }
    }
}

#[test]
fn a_folder_made_elsewhere_or_beside_a_link_keeps_its_review() {
    let f = fixture("controls-folder-held");
    for command in [
        "mkdir -p ~/.codex/skills/acme && echo done > ~/.codex/plans/notes.md",
        "mkdir -p ~/.codex/plans/acme && echo '{}' > ~/.codex/hooks.json",
        "mkdir -p ~/.codex/plans/acme && echo done > ~/.codex/plans/acme/notes.sh",
        "mkdir -m 777 ~/.codex/plans/acme && echo done > ~/.codex/plans/acme/notes.md",
        "mkdir -p ~/.codex/plans/acme && ln -s ~/.codex/hooks.json ~/.codex/plans/acme/notes.md && echo done > ~/.codex/plans/acme/notes.md",
    ] {
        let (action, _) = decision(&f, "omp", command);
        assert_ne!(action, "allow", "{command}");
    }
}
