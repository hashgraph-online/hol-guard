use super::ENTRY_REASON_TEXT;
use crate::contained_entry::write;
use crate::pretool::workspace_contained_tests::{controls, host, workspace, CONTAINED};
use guard_contracts::PreToolResultV1;
use std::path::{Path, PathBuf};

const REVIEW: &str = "native_command_review_required";

pub(super) fn guard_home(name: &str, harnesses: &[&str]) -> PathBuf {
    let root = std::env::temp_dir().join(format!("guard-entry-home-{}-{name}", std::process::id()));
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

pub(super) fn decide(harness: &str, command: &str, cwd: &Path, home: &Path) -> PreToolResultV1 {
    let controls = controls();
    let context = crate::pretool::PathContext {
        guard_home: home.to_str(),
        ..crate::pretool::PathContext::for_session(Some("/Users/nobody"), cwd.to_str(), None)
    };
    crate::pretool::evaluate_pre_tool_envelope_with_execution_context(
        harness,
        "PreToolUse",
        &serde_json::json!({"tool_name": "bash", "tool_input": {"command": command}}),
        Some(&controls),
        None,
        context,
        None,
    )
}

/// Generic reviews the classifier raises only because it cannot prove the
/// command's shape: a path outside the workspace, a search past ignore
/// rules. Inside the sandbox each one either works or fails with an
/// ordinary error.
pub(super) const UNPROVEN: [&str; 12] = [
    "rg --no-ignore kept docs",
    "rg --no-ignore TODO",
    "rg --no-ignore -n retry-window-marker client generated",
    "rg --no-ignore-vcs TODO src",
    "xargs wc -l < notes/sources.txt",
    "rg --no-ignore kept; wc -l datasets/run-1/summary.csv",
    "rg --no-ignore kept; cp notes/plan.md shared-drop/plan.md",
    "rg --no-ignore kept; make -C lib",
    "rg --no-ignore kept; cp out.json other/",
    "rg --no-ignore kept; find . -name '*.py'",
    "rg --no-ignore kept; tar -czf backup.tgz src",
    "rg --no-ignore kept; python3 tool.py data.csv",
];

/// Commands that read or write outside the workspace. Turning entry on must
/// not hand Guard's own stop to the sandbox.
const OUTSIDE: [&str; 11] = [
    "python3 ../shared/tool.py",
    "wc -l ~/datasets/run-1/summary.csv",
    "cp notes/plan.md ../shared-drop/plan.md",
    "cp out.json ../mirror.git/drop/",
    "make -C ../lib",
    "cp out.json ../other/",
    "find .. -name '*.py'",
    "tar -czf ../backup.tgz .",
    "python3 tool.py ~/data.csv",
    "node ../shared/tool.js",
    "cd sub && python3 ../../shared/tool.py",
];

#[test]
fn a_path_outside_the_workspace_keeps_the_decision_it_has_with_entry_off() {
    let ws = workspace("entry-outside", true);
    std::fs::create_dir_all(ws.join("sub")).unwrap();
    let off = guard_home("outside-off", &[]);
    let on = guard_home("outside-on", &["omp"]);
    for command in OUTSIDE {
        let before = decide("omp", command, &ws, &off);
        let after = decide("omp", command, &ws, &on);
        assert_eq!(before.minimum_action, "review", "{command}");
        assert_eq!(after.minimum_action, before.minimum_action, "{command}");
        assert_eq!(after.reason_code, before.reason_code, "{command}");
    }
}

#[test]
fn an_unproven_command_runs_contained_only_once_the_user_turns_entry_on() {
    let ws = workspace("entry-on", true);
    std::fs::write(ws.join("tool.py"), "print(1)\n").unwrap();
    let off = guard_home("off", &[]);
    let on = guard_home("on", &["omp"]);
    for command in UNPROVEN {
        let before = decide("omp", command, &ws, &off);
        assert_eq!(before.minimum_action, "review", "{command}");
        assert_eq!(before.reason_code, REVIEW, "{command}");
        let after = decide("omp", command, &ws, &on);
        if !(cfg!(unix) && host()) {
            assert_eq!(after.reason_code, REVIEW, "{command}");
            continue;
        }
        assert_eq!(after.reason_code, CONTAINED, "{command}");
        assert_eq!(after.minimum_action, "sandbox-required", "{command}");
        assert_eq!(after.reason, ENTRY_REASON_TEXT, "{command}");
    }
}

#[test]
fn entry_applies_only_to_the_harness_it_names() {
    let ws = workspace("entry-harness", true);
    let codex_only = guard_home("codex-only", &["codex"]);
    for command in UNPROVEN {
        assert_eq!(
            decide("omp", command, &ws, &codex_only).reason_code,
            REVIEW,
            "{command}"
        );
    }
}

#[test]
fn what_the_sandbox_cannot_answer_for_keeps_its_review() {
    let ws = workspace("entry-kept", true);
    let off = guard_home("kept-off", &[]);
    let on = guard_home("kept-on", &["omp"]);
    for command in [
        // Removing the workspace is not undone by the sandbox.
        "rm -rf .",
        // Supply-chain admission owns one-shot executions and installs.
        "npx cowsay hi",
        "npm install left-pad",
        // Network clients would only fail in the sandbox.
        "curl -s https://example.invalid/a -o page.html",
        "docker build .",
        "ssh build-host make",
        // Privilege escalation is never granted there.
        "sudo make install",
        "doas make install",
        // Guard's own state stays out of the box even though the sandbox would
        // deny the write: an interpreter or a database client keeps its
        // review, and a plain write is a block (`guard_surface_writes`).
        "sqlite3 /Users/nobody/.hol-guard/guard.db \"update approval_requests set status = 'approved'\"",
        "python3 tool.py ~/.hol-guard/policy.json",
        "cp notes/settings.toml ~/.hol-guard/config.toml",
    ] {
        let before = decide("omp", command, &ws, &off);
        let after = decide("omp", command, &ws, &on);
        assert_ne!(after.reason_code, CONTAINED, "{command}");
        assert_eq!(after.minimum_action, before.minimum_action, "{command}");
        assert_eq!(after.reason_code, before.reason_code, "{command}");
    }
}

#[test]
fn a_proven_command_keeps_the_route_it_already_had() {
    let ws = workspace("entry-proven", true);
    let off = guard_home("proven-off", &[]);
    let on = guard_home("proven-on", &["omp"]);
    for command in ["python3 app.py", "git status", "ls"] {
        let before = decide("omp", command, &ws, &off);
        let after = decide("omp", command, &ws, &on);
        assert_eq!(after.minimum_action, before.minimum_action, "{command}");
        assert_eq!(after.reason_code, before.reason_code, "{command}");
        assert_eq!(after.reason, before.reason, "{command}");
    }
}

#[test]
fn the_entry_reason_is_one_sentence() {
    assert_eq!(ENTRY_REASON_TEXT.matches(". ").count(), 0);
    assert!(ENTRY_REASON_TEXT.ends_with('.'));
    assert!(!ENTRY_REASON_TEXT.contains("http"));
    assert!(!ENTRY_REASON_TEXT.to_lowercase().contains("approv"));
}

/// The box withholds only the fixed secret class by path, so it would open a
/// file the read review holds for its name. An existing operand named for a
/// credential keeps the review; a missing one, such as a search word, does
/// not.
#[test]
fn an_operand_named_for_a_credential_keeps_its_review() {
    let ws = workspace("entry-named", true);
    std::fs::create_dir_all(ws.join("docs/design")).unwrap();
    std::fs::create_dir_all(ws.join("notes")).unwrap();
    std::fs::write(
        ws.join("docs/design/brand-github-token.txt"),
        "synthetic marker\n",
    )
    .unwrap();
    let on = guard_home("named-on", &["omp"]);
    for command in [
        "cat docs/design/brand-github-token.txt",
        "rg --no-ignore kept docs/design/brand-github-token.txt",
    ] {
        let after = decide("omp", command, &ws, &on);
        assert_ne!(after.reason_code, CONTAINED, "{command}");
        assert_ne!(after.minimum_action, "sandbox-required", "{command}");
    }
    let absent = decide(
        "omp",
        "rg --no-ignore TODO notes; wc -l notes/release-token-rotation.txt",
        &ws,
        &on,
    );
    if !(cfg!(unix) && host()) {
        return;
    }
    assert_eq!(absent.reason_code, CONTAINED, "{}", absent.reason);
    assert_eq!(absent.minimum_action, "sandbox-required");
}

fn decide_late(harness: &str, command: &str, cwd: &Path, home: &Path) -> PreToolResultV1 {
    let controls = controls();
    let context = crate::pretool::PathContext {
        guard_home: home.to_str(),
        ..crate::pretool::PathContext::for_session(Some("/Users/nobody"), cwd.to_str(), None)
    };
    crate::pretool::evaluate_pre_tool_envelope_with_execution_context(
        harness,
        "PreToolUse",
        &serde_json::json!({"tool_name": "bash", "tool_input": {"command": command}}),
        Some(&controls),
        Some(std::time::Instant::now() - std::time::Duration::from_secs(1)),
        context,
        None,
    )
}

const TIMED_OUT: &str = "native_command_extension_evaluation_timed_out";

/// A check that ran out of time sends the command to the sandbox rather than
/// to an ask, and says the check did not finish: the sink launches it only
/// once a second check finishes and agrees.
#[test]
fn a_check_that_ran_out_of_time_runs_contained_once_entry_is_on() {
    let ws = workspace("entry-late", true);
    let off = guard_home("late-off", &[]);
    let on = guard_home("late-on", &["omp"]);
    for command in [
        "rg --no-ignore kept docs",
        "rg --no-ignore TODO",
        "rg --no-ignore kept docs 2>/dev/null",
    ] {
        let before = decide_late("omp", command, &ws, &off);
        assert_eq!(before.minimum_action, "review", "{command}");
        assert_eq!(before.reason_code, TIMED_OUT, "{command}");
        let after = decide_late("omp", command, &ws, &on);
        if !(cfg!(unix) && host()) {
            assert_eq!(after.reason_code, TIMED_OUT, "{command}");
            continue;
        }
        assert_eq!(after.reason_code, CONTAINED, "{command}");
        assert_eq!(after.minimum_action, "sandbox-required", "{command}");
        assert_eq!(
            after.reason,
            crate::contained_entry::UNFINISHED_ENTRY_REASON,
            "{command}"
        );
    }
}

/// Running out of time does not loosen the screens the sandbox cannot answer
/// for: they still run, and what they keep stays a review.
#[test]
fn a_check_that_ran_out_of_time_keeps_what_the_sandbox_cannot_answer_for() {
    let ws = workspace("entry-late-kept", true);
    let off = guard_home("late-kept-off", &[]);
    let on = guard_home("late-kept-on", &["omp"]);
    for command in [
        "rm -rf .",
        "rm -rf client",
        "find . -name '*.log' -delete",
        "mv notes/plan.md notes/old.md",
        "cp replacement.txt notes/plan.md",
        "python3 tool.py | tee notes/plan.md",
        "install -m 644 replacement.txt notes/plan.md",
        "git clean -fdx",
        "python3 tool.py > notes/plan.md",
        "python3 tool.py >> notes/plan.md",
        "npm install left-pad",
        "curl -s https://example.invalid/a -o page.html",
        "sudo make install",
        "patch -p0 < change.patch",
        "ed -s notes/plan.md < edits.ed",
        "ex -s notes/plan.md < edits.ex",
        "vim -es notes/plan.md < edits.vim",
        "sort -o notes/plan.md replacement.txt",
        "sort -ronotes/plan.md replacement.txt",
        "sort --output=notes/plan.md replacement.txt",
        "shuf --output notes/plan.md replacement.txt",
    ] {
        let before = decide_late("omp", command, &ws, &off);
        let after = decide_late("omp", command, &ws, &on);
        assert_ne!(after.reason_code, CONTAINED, "{command}");
        assert_eq!(after.minimum_action, before.minimum_action, "{command}");
    }
}

#[test]
fn the_unfinished_entry_reason_is_one_sentence() {
    let text = crate::contained_entry::UNFINISHED_ENTRY_REASON;
    assert_eq!(text.matches(". ").count(), 0);
    assert!(text.ends_with('.'));
    assert!(!text.contains("http"));
    assert!(!text.to_lowercase().contains("approv"));
    assert_ne!(text, ENTRY_REASON_TEXT);
}

#[test]
fn a_session_lookup_or_a_brace_expanded_edit_keeps_its_review() {
    let ws = workspace("entry-lookup", true);
    let off = guard_home("lookup-off", &[]);
    let on = guard_home("lookup-on", &["omp"]);
    for command in [
        // The sandbox's fresh shell has none of the session's functions or
        // aliases, so its answer would be wrong rather than safe.
        "which hol_probe_func",
        "command -v probe_alias",
        "whence -v probe_alias",
        "type probe_func",
        // The shell turns one word into a delete-every-line script and a
        // file the command never names as written.
        "find src -type f -exec sed -i '' {d,README.md} {} +",
        "sed -i {s/a/b/,README.md} notes.txt",
        "{sed,-i} d notes.txt",
    ] {
        let before = decide("omp", command, &ws, &off);
        let after = decide("omp", command, &ws, &on);
        // Entry adds no sandbox run of its own; one the classifier already
        // chose with entry off stays as it was.
        if before.reason_code != CONTAINED {
            assert_ne!(
                after.reason_code, CONTAINED,
                "{command}\nbefore: {before:#?}\nafter: {after:#?}"
            );
        }
        assert_eq!(after.minimum_action, before.minimum_action, "{command}");
        assert_eq!(after.reason_code, before.reason_code, "{command}");
    }
}

/// The only things that stop or ask in a sandboxed session: a stop a
/// protection case depends on, a held crossing, a folder grant offered after
/// a denial, and a rule the user or an administrator wrote. Each command here
/// is one of the first two classes and must still be asked or stopped.
const ASKED: [(&str, &str); 9] = [
    (
        "protected object",
        "cp notes/settings.toml ~/.hol-guard/config.toml",
    ),
    (
        "protected object",
        "cat > .git/config < notes/settings.toml",
    ),
    (
        "protected object",
        "cp notes/settings.toml .git/hooks/pre-commit",
    ),
    ("protected object", "printf 'export A=1\\n' >> ~/.zshrc"),
    ("held crossing", "npm install left-pad"),
    ("held crossing", "npx cowsay hi"),
    (
        "held crossing",
        "curl -s https://example.invalid/a -o page.html",
    ),
    ("held crossing", "sudo make install"),
    ("held crossing", "ssh build-host make"),
];

/// Ordinary work that shares a trigger word with a kept stop. In a sandboxed
/// session none of it may ask: it is allowed, or it runs in the box.
const NEIGHBORS: [&str; 7] = [
    "rg token src",
    "rg -n hol-guard docs",
    "git log --oneline -n 5",
    "printf 'about hol-guard\\n' > notes/guard-name.txt",
    "cp notes/settings.toml notes/hol-guard-notes.md",
    "sed -i s/retry/attempts/ notes/settings.toml",
    "rg --no-ignore kept docs",
];

#[test]
fn in_a_sandboxed_session_only_the_four_classes_ask_or_stop() {
    if !(cfg!(unix) && host()) {
        return;
    }
    let ws = workspace("entry-classes", true);
    std::fs::write(ws.join("tool.py"), "print(1)\n").unwrap();
    std::fs::create_dir_all(ws.join("notes")).unwrap();
    std::fs::write(ws.join("notes/settings.toml"), "retry = 3\n").unwrap();
    let on = guard_home("classes-on", &["omp"]);
    for (class, command) in ASKED {
        let after = decide("omp", command, &ws, &on);
        assert_ne!(after.reason_code, CONTAINED, "{class}: {command}");
        assert_ne!(after.minimum_action, "allow", "{class}: {command}");
    }
    for command in UNPROVEN.iter().copied().chain(NEIGHBORS) {
        let after = decide("omp", command, &ws, &on);
        assert_ne!(
            after.minimum_action, "review",
            "a review outside the four classes in a sandboxed session: {command} ({})",
            after.reason_code
        );
        assert_ne!(
            after.minimum_action, "block",
            "a stop outside the four classes in a sandboxed session: {command} ({})",
            after.reason_code
        );
    }
}

#[test]
fn a_call_its_hook_cannot_route_into_the_sink_keeps_its_review() {
    let ws = workspace("entry-unreachable", true);
    let on = guard_home("unreachable-on", &["codex"]);
    let controls = controls();
    let context = crate::pretool::PathContext {
        guard_home: on.to_str(),
        ..crate::pretool::PathContext::for_session(Some("/Users/nobody"), ws.to_str(), None)
    };
    let mut payload =
        serde_json::json!({"tool_name": "Bash", "tool_input": {"command": UNPROVEN[1]}});
    payload[crate::contained_entry::UNREACHABLE_FIELD] = true.into();
    let result = crate::pretool::evaluate_pre_tool_envelope_with_execution_context(
        "codex",
        "PreToolUse",
        &payload,
        Some(&controls),
        None,
        context,
        None,
    );
    assert_eq!(result.minimum_action, "review");
    assert_eq!(result.reason_code, REVIEW);
}

#[test]
fn a_call_with_no_time_left_keeps_its_review() {
    let ws = workspace("entry-spent", true);
    let on = guard_home("spent", &["omp"]);
    for command in ["rg --no-ignore TODO", "xargs wc -l < notes/sources.txt"] {
        let decision = super::budget::with_left(std::time::Duration::ZERO, || {
            decide("omp", command, &ws, &on)
        });
        assert_eq!(decision.minimum_action, "review", "{command}");
        assert_eq!(decision.reason_code, REVIEW, "{command}");
    }
}

/// Trial only: the same session with a home folder that exists and one that
/// does not.
#[test]
fn trial_answers_with_and_without_a_real_home() {
    if !(cfg!(unix) && host()) {
        return;
    }
    let ws = workspace("entry-home-trial", true);
    std::fs::create_dir_all(ws.join("notes")).unwrap();
    std::fs::write(ws.join("notes/settings.toml"), "retry = 3\n").unwrap();
    let on = guard_home("home-trial-on", &["omp"]);
    let off = guard_home("home-trial-off", &[]);
    let real = std::env::var("HOME").unwrap();
    let controls = controls();
    let others = [
        "printf 'hello\\n' > notes/guard-name.txt",
        "printf 'about hol-guard\\n' > notes/a.txt",
        "printf 'hello\\n' > notes/a.txt",
        "touch notes/a.txt",
    ];
    let asked = ASKED.map(|(_, command)| command);
    for command in NEIGHBORS.into_iter().chain(others).chain(asked) {
        for (label, home) in [("real", real.as_str()), ("missing", "/Users/nobody")] {
            for (entry, guard) in [("on", &on), ("off", &off)] {
                let context = crate::pretool::PathContext {
                    guard_home: guard.to_str(),
                    ..crate::pretool::PathContext::for_session(Some(home), ws.to_str(), None)
                };
                let answer = crate::pretool::evaluate_pre_tool_envelope_with_execution_context(
                    "omp",
                    "PreToolUse",
                    &serde_json::json!({"tool_name": "bash", "tool_input": {"command": command}}),
                    Some(&controls),
                    None,
                    context,
                    None,
                );
                println!(
                    "TRIAL home={label} entry={entry} {} {} | {command}",
                    answer.minimum_action, answer.reason_code
                );
            }
        }
    }
}
