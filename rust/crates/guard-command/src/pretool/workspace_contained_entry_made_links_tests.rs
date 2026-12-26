use super::keeps_review;
use crate::contained_entry::write;
use crate::pretool::workspace_contained_tests::{controls, host, workspace, CONTAINED};
use guard_contracts::PreToolResultV1;
use std::path::{Path, PathBuf};

fn model(command: &str) -> crate::CanonicalCommandV1 {
    crate::parse_command(&crate::CommandModelRequestV1 {
        command: command.to_owned(),
        dialect: "posix".to_owned(),
        transport: "shell_string".to_owned(),
        extraction_provenance: "guard-shell".to_owned(),
    })
    .unwrap()
}

fn guard_home(name: &str, harnesses: &[&str]) -> PathBuf {
    let root = std::env::temp_dir().join(format!(
        "guard-made-links-home-{}-{name}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    // Off is the user's recorded choice: a missing file is the default.
    write(
        &root,
        &crate::contained_entry_tests_support::only(harnesses),
    )
    .unwrap();
    root
}

fn decide(command: &str, cwd: &Path, home: &Path) -> PreToolResultV1 {
    let controls = controls();
    let context = crate::pretool::PathContext {
        guard_home: home.to_str(),
        ..crate::pretool::PathContext::for_session(Some("/Users/nobody"), cwd.to_str(), None)
    };
    crate::pretool::evaluate_pre_tool_envelope_with_execution_context(
        "omp",
        "PreToolUse",
        &serde_json::json!({"tool_name": "bash", "tool_input": {"command": command}}),
        Some(&controls),
        None,
        context,
        None,
    )
}

fn kept(command: &str) -> bool {
    keeps_review(&model(command), Some(command), Path::new("/work/space"))
}

/// A link the command makes is not on disk when Guard checks it, so a write
/// through it keeps the review the command gets with the sandbox off.
#[test]
fn a_link_made_in_the_run_and_written_through_keeps_guards_review() {
    let ws = workspace("made-links-kept", true);
    std::fs::create_dir_all(ws.join("src")).unwrap();
    std::fs::write(ws.join("src/one.ts"), "export const one = 1;\n").unwrap();
    let off = guard_home("kept-off", &[]);
    let on = guard_home("kept-on", &["omp"]);
    for command in [
        "ln -s .git x && echo hook > x/hooks/pre-commit",
        "ln -s .git repo-meta && cp src/one.ts repo-meta/config",
        "ln -s .git x; cat x/HEAD",
        "cp -s .git x && cp src/one.ts x/config",
        "ln -s ../.hol-guard state && printf 'x' > state/policy.json",
        "ln -s .env alias.txt && cp src/one.ts alias.txt",
    ] {
        let before = decide(command, &ws, &off);
        let after = decide(command, &ws, &on);
        assert_ne!(after.reason_code, CONTAINED, "{command}");
        assert_eq!(after.minimum_action, before.minimum_action, "{command}");
        assert_eq!(after.reason_code, before.reason_code, "{command}");
    }
}

/// A write through a link the same command made is kept at the predicate. The
/// general workspace route (which takes this shape with the sandbox off as
/// well) is not contained entry's to change, so the end-to-end decision is
/// only compared with the sandbox-off one.
#[test]
fn a_write_through_a_link_the_command_made_is_kept_and_matches_the_sandbox_off_route() {
    let ws = workspace("made-links-ordinary-write", true);
    let off = guard_home("write-off", &[]);
    let on = guard_home("write-on", &["omp"]);
    let command = "ln -s src lib && cp src/one.ts lib/two.ts";
    assert!(kept(command), "{command}");
    let before = decide(command, &ws, &off);
    let after = decide(command, &ws, &on);
    assert_eq!(after.minimum_action, before.minimum_action, "{command}");
    assert_eq!(after.reason_code, before.reason_code, "{command}");
}

#[test]
fn a_link_maker_the_parser_does_not_show_keeps_the_review() {
    for command in [
        "sh -c 'ln -s .git x && echo hi > x/config'",
        "python3 - <<'PY'\nimport os\nos.symlink('.git', 'x')\nPY",
        "bash -c \"ln -s src lib\"",
        "bash -c 'ln -s .git x && echo hi > x/config'",
        "xargs ln -s",
    ] {
        assert!(kept(command), "{command}");
    }
}

#[test]
fn a_link_to_a_protected_place_keeps_the_review_even_when_only_read() {
    for command in [
        "ln -s .git x; cat x/HEAD",
        "ln -s ~/.ssh keys && cat keys/config",
        "ln -s /etc/hosts hosts && cat hosts",
        "ln -sf .env .env.example; cat .env.example",
        "ln -s .git/hooks h",
    ] {
        assert!(kept(command), "{command}");
    }
}

/// An ordinary link inside the workspace costs no review: it is read, or its
/// name is never written through.
#[test]
fn an_ordinary_link_still_runs_contained() {
    for command in [
        "ln -s src lib && npm test",
        "ln -s src lib && cat lib/one.ts",
        "ln -s plan-final.md notes/plan-latest.md && cat notes/plan-latest.md",
        "ln -sf ../shared/tsconfig.base.json tsconfig.json && npm run build",
        "cp notes/plan.md notes/plan-draft.md",
    ] {
        assert!(!kept(command), "{command}");
    }
    if !host() {
        return;
    }
    let ws = workspace("made-links-ordinary", true);
    let on = guard_home("ordinary-on", &["omp"]);
    let command = "ln -s src lib && cp out.json copy.json";
    assert_eq!(
        decide(command, &ws, &on).reason_code,
        CONTAINED,
        "{command}"
    );
}

/// A link the command makes can be what a later read opens, so no spelling of
/// that runs, with contained entry off or on. The single command whose file is
/// open before its link exists asks the user, both times.
#[test]
fn a_link_made_beside_an_input_file_is_never_allowed() {
    let ws = workspace("made-links-input", true);
    std::fs::create_dir_all(ws.join("notes")).unwrap();
    std::fs::write(ws.join("notes/plan.md"), "plan\n").unwrap();
    std::fs::write(ws.join("notes/names.txt"), "shown.md\n").unwrap();
    let off = guard_home("input-off", &[]);
    let on = guard_home("input-on", &["omp"]);
    for command in [
        "ln -s .env shown.md; cat < shown.md",
        "ln -s .env shown.md && cat < shown.md",
        "ln -s .env shown.md & cat < shown.md",
        "ln -sf .env shown.md | cat < shown.md",
        "$(ln -s .env shown.md) < shown.md",
        "ln -s notes/plan.md shown.md; cat < shown.md",
        "ln -s notes/plan.md shown.md && cat < shown.md",
        "ln -s notes/plan.md shown.md & cat < shown.md",
        "ln -sf notes/plan.md shown.md | cat < shown.md",
        "$(ln -s notes/plan.md shown.md) < shown.md",
    ] {
        for home in [&off, &on] {
            let found = decide(command, &ws, home);
            assert_eq!(found.decision, "deny", "{command}: {}", found.reason_code);
            assert_ne!(found.minimum_action, "allow", "{command}");
        }
    }
    let quiet = "xargs -I{} ln -sf ../notes/plan.md {} < notes/names.txt";
    for home in [&off, &on] {
        let found = decide(quiet, &ws, home);
        assert_eq!(found.minimum_action, "review", "{}", found.reason_code);
    }
}
