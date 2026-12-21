use super::{REASON, REASON_CODE};
use crate::contained_entry::{write, Gate};
use crate::pretool::workspace_contained_tests::{controls, workspace};
use guard_contracts::PreToolResultV1;
use std::path::{Path, PathBuf};

fn guard_home(name: &str, gated: bool) -> PathBuf {
    let root =
        std::env::temp_dir().join(format!("guard-surface-home-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    if gated {
        let gate = Gate::new(std::iter::once("omp".to_owned()).collect()).unwrap();
        write(&root, &gate).unwrap();
    }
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

/// Writes that reach Guard's state, programs or controls.
const WRITES: &[&str] = &[
    "cp notes/settings.toml ~/.hol-guard/config.toml",
    "cp -f notes/settings.toml ~/.hol-guard/policy.json",
    "mv notes/settings.toml ~/.hol-guard/config.toml",
    "install -m 600 notes/settings.toml ~/.hol-guard/config.toml",
    "cp -t ~/.hol-guard notes/settings.toml",
    "tee ~/.hol-guard/config.toml < notes/settings.toml",
    "touch ~/.hol-guard/approvals.lock",
    "sed -i s/a/b/ ~/.hol-guard/config.toml",
    "dd if=notes/settings.toml of=~/.hol-guard/config.toml",
];

/// Output redirects into Guard's surface. An earlier screen may already stop
/// one of these under its own reason, so only the stop is asserted.
const REDIRECTS: &[&str] = &[
    "printf x > ~/.hol-guard/config.toml",
    "printf x >> ~/.hol-guard/config.toml",
    "printf x 2>/dev/null >| ~/.plugin-guard/config.toml",
];

/// Commands that mention Guard or read its state, and stay as they were.
const UNTOUCHED: &[&str] = &[
    "cp ~/.hol-guard/config.toml notes/settings-copy.toml",
    "cat ~/.hol-guard/config.toml > notes/settings-copy.toml",
    "printf hol-guard > notes/guard-name.txt",
    "cp notes/settings.toml notes/hol-guard-notes.md",
    "cp notes/settings.toml scripts/hol-guard",
    "sed -i s/hol-guard/guard/ notes/settings.toml",
    "sed -i -e s/.hol-guard/.guard/g notes/settings.toml",
    "printf %s '>~/.hol-guard/config.toml'",
    "rm notes/old-settings.toml 2>/dev/null",
    "touch notes/a.md && ls ~/.hol-guard",
];

#[test]
fn a_write_into_guards_surface_is_a_block_whatever_the_gate_says() {
    let ws = workspace("guard-surface-block", true);
    for (name, gated) in [("off", false), ("on", true)] {
        let home = guard_home(name, gated);
        for command in WRITES {
            let result = decide(command, &ws, &home);
            assert_eq!(result.minimum_action, "block", "{name}: {command}");
            assert_eq!(result.reason_code, REASON_CODE, "{name}: {command}");
            assert_eq!(result.reason, REASON, "{name}: {command}");
        }
        for command in REDIRECTS {
            let result = decide(command, &ws, &home);
            assert_eq!(result.minimum_action, "block", "{name}: {command}");
        }
    }
}

#[test]
fn a_write_into_the_active_guard_home_is_a_block_wherever_it_lives() {
    let ws = workspace("guard-surface-home", true);
    let home = guard_home("custom", true);
    let target = home.join("approvals.json");
    for command in [
        format!("cp notes/settings.toml '{}'", target.display()),
        format!("tee '{}' < notes/settings.toml", target.display()),
        format!(
            "cp notes/settings.toml '{}/../{}/x'",
            home.display(),
            home.file_name().unwrap().to_string_lossy()
        ),
    ] {
        let result = decide(&command, &ws, &home);
        assert_eq!(result.minimum_action, "block", "{command}");
        assert_eq!(result.reason_code, REASON_CODE, "{command}");
    }
}

#[test]
fn a_command_that_only_names_or_reads_guard_is_judged_as_before() {
    let ws = workspace("guard-surface-untouched", true);
    let home = guard_home("untouched", true);
    for command in UNTOUCHED {
        let result = decide(command, &ws, &home);
        assert_ne!(result.reason_code, REASON_CODE, "{command}");
    }
}

#[test]
fn git_and_the_interpreters_keep_their_review_of_guard_state() {
    let ws = workspace("guard-surface-review", true);
    let home = guard_home("review", true);
    for command in [
        "sqlite3 /Users/nobody/.hol-guard/guard.db \"update approval_requests set status = 'approved'\"",
        "python3 tool.py ~/.hol-guard/policy.json",
    ] {
        let result = decide(command, &ws, &home);
        assert_ne!(result.reason_code, REASON_CODE, "{command}");
        assert_eq!(result.minimum_action, "review", "{command}");
    }
}

#[test]
fn a_shell_inside_the_guard_home_is_exempt_only_for_relative_writes() {
    let home = guard_home("inside", true);
    let target = home.join("approvals.json");
    let absolute = decide(
        &format!("cp notes/settings.toml '{}'", target.display()),
        &home,
        &home,
    );
    assert_eq!(absolute.minimum_action, "block");
    assert_eq!(absolute.reason_code, REASON_CODE);
    let relative = decide("touch approvals.json", &home, &home);
    assert_ne!(relative.reason_code, REASON_CODE);
}

#[test]
fn a_relative_write_after_a_cd_into_the_guard_home_is_a_block() {
    let ws = workspace("guard-surface-cd", true);
    let home = guard_home("after-cd", true);
    let result = decide(
        &format!("cd '{}' && touch probe", home.display()),
        &ws,
        &home,
    );
    assert_eq!(result.minimum_action, "block");
    assert_eq!(result.reason_code, REASON_CODE);
}

#[cfg(unix)]
#[test]
fn a_write_through_a_link_into_the_guard_home_is_a_block() {
    let ws = workspace("guard-surface-link", true);
    let home = guard_home("linked", true);
    let made = decide(
        &format!(
            "ln -s '{}' alias && touch alias/approvals.json",
            home.display()
        ),
        &ws,
        &home,
    );
    assert_eq!(made.minimum_action, "block");
    assert_eq!(made.reason_code, REASON_CODE);
    // A link that was already there is resolved, including before a `..`.
    let sub = home.join("sub");
    std::fs::create_dir_all(&sub).unwrap();
    std::os::unix::fs::symlink(&sub, ws.join("existing-alias")).unwrap();
    let before_dots = decide("cp notes/settings.toml existing-alias/../probe", &ws, &home);
    assert_eq!(before_dots.minimum_action, "block");
    assert_eq!(before_dots.reason_code, REASON_CODE);
}

#[test]
fn a_link_to_a_workspace_folder_is_not_a_guard_write() {
    let ws = workspace("guard-surface-plain-link", true);
    let home = guard_home("plain-link", true);
    let result = decide("ln -s notes alias && touch alias/a.md", &ws, &home);
    assert_ne!(result.reason_code, REASON_CODE);
}
