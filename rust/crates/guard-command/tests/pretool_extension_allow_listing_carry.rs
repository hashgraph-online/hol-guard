#![cfg(unix)]
//! A status report an agent builds before it lands work: fetch the base,
//! print the latest commit, list the worktrees, then ask whether a commit is
//! already on the base. With every Git permission allowed, each step passes
//! on its own, so the chain passes too.
//!
//! The Git ref read at the end (`git merge-base --is-ancestor`) is proven by
//! Guard rather than by a permission, and the proof carries it only past
//! steps that leave the configuration it runs under alone. `git worktree
//! list`, `git status` and the other listings write nothing, so they no
//! longer end that carry. A step that can write a file a later read runs
//! under still does.

use crate::git_helper_fixture as fixture;
use fixture::FixtureCleanup;
use serde_json::json;
use std::path::{Path, PathBuf};

fn git(root: &Path, directory: &Path, arguments: &[&str]) {
    let status = std::process::Command::new("git")
        .arg("-C")
        .arg(directory)
        .args(arguments)
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap())
        .env("HOME", root)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .status()
        .unwrap();
    assert!(status.success(), "git {arguments:?}");
}

/// `root/project` is the session's checkout and `root/other` a second
/// checkout beside it, each one commit deep with a GitHub `origin`.
fn checkouts(label: &str) -> (PathBuf, FixtureCleanup) {
    let root = std::env::temp_dir().join(format!(
        "guard-extension-allow-listing-carry-{label}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&root);
    for (name, remote) in [
        ("project", "https://github.com/example-org/app-portal.git"),
        (
            "other",
            "https://github.com/example-org/storefront-portal.git",
        ),
    ] {
        let directory = root.join(name);
        std::fs::create_dir_all(&directory).unwrap();
        git(&root, &directory, &["init", "--quiet", "-b", "main"]);
        git(&root, &directory, &["config", "user.name", "Guard Fixture"]);
        git(
            &root,
            &directory,
            &["config", "user.email", "guard-fixture@example.invalid"],
        );
        git(&root, &directory, &["remote", "add", "origin", remote]);
        std::fs::write(directory.join("tracked.txt"), "fixture\n").unwrap();
        git(&root, &directory, &["add", "tracked.txt"]);
        git(&root, &directory, &["commit", "--quiet", "-m", "fixture"]);
    }
    let root = root.canonicalize().unwrap();
    (root.clone(), FixtureCleanup(root))
}

fn every_permission(
    state: &str,
) -> guard_command::native_command_controls::CompiledNativeCommandControls {
    let program = guard_command::native_command_program::packaged_command_program().unwrap();
    let controls: Vec<_> = program
        .extensions
        .iter()
        .flat_map(|extension| extension.permissions.iter())
        .map(|permission| {
            json!({"target_kind":"permission", "target_id":permission.permission_id, "state":state})
        })
        .collect();
    let value = json!({
        "schema":"guard.native-command-control-binding.v1",
        "program_digest":program.program_digest, "catalog_digest":program.catalog_digest,
        "trust_digest":program.trust_digest, "health":"protected", "revision":1,
        "managed_revision":0, "effective_digest":"", "layers":[{
            "schema_version":"1.0.0", "kind":"local-admin", "catalog_digest":program.catalog_digest,
            "global_lockdown":false, "controls":controls
        }]
    });
    let mut binding: guard_contracts::NativeCommandControlBindingV1 =
        serde_json::from_value(value).unwrap();
    binding.effective_digest = binding.compute_effective_digest().unwrap();
    guard_command::native_command_controls::CompiledNativeCommandControls::new(&binding).unwrap()
}

fn decide(
    root: &Path,
    cwd: &Path,
    harness: &str,
    command: &str,
    controls: &guard_command::native_command_controls::CompiledNativeCommandControls,
) -> guard_contracts::PreToolResultV1 {
    fixture::evaluate_pre_tool_envelope_with_context(
        harness,
        "PreToolUse",
        &json!({"tool_name":"bash", "tool_input":{"command":command}}),
        Some(controls),
        None,
        root.to_str(),
        cwd.to_str(),
    )
}

const HARNESSES: &[&str] = &["omp", "zcode", "codex", "claude-code", "cursor", "qoder"];

const ANCESTOR: &str =
    "git merge-base --is-ancestor HEAD origin/main && echo merged || echo pending";

#[test]
fn a_ref_read_after_an_allowed_listing_runs_without_review() {
    let (root, _cleanup) = checkouts("allow");
    let controls = every_permission("enabled");
    let project = root.join("project");
    let other = root.join("other");
    let commands = vec![
        format!(
            "cd {} && git fetch origin main --quiet 2>&1 | tail -5; echo '--- origin/main:'; \
             git log -1 --format='%H %s' origin/main; echo '--- ahead/behind:'; \
             git rev-list --left-right --count main...origin/main; echo '--- worktrees:'; \
             git worktree list; echo '--- ancestor:'; {ANCESTOR}",
            other.display()
        ),
        format!("git worktree list; {ANCESTOR}"),
        format!("git worktree list --porcelain && git rev-parse HEAD && {ANCESTOR}"),
        format!("git status --short; git merge-base HEAD origin/main"),
        format!("git ls-remote --heads origin main; git log -1 --oneline origin/main"),
        format!("git worktree prune && git worktree list && {ANCESTOR}"),
        format!("cd {} && git worktree list; {ANCESTOR}", other.display()),
    ];
    let mut failures = Vec::new();
    for harness in HARNESSES {
        for command in &commands {
            let result = decide(&root, &project, harness, command, &controls);
            if result.decision != "allow" {
                failures.push(format!(
                    "{harness}: {command}: {} {}",
                    result.decision, result.reason_code
                ));
            }
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

#[test]
fn a_step_that_can_rewrite_what_the_read_runs_under_keeps_its_review() {
    let (root, _cleanup) = checkouts("review");
    let project = root.join("project");
    // A diff pointed over `.git/config` rewrites the configuration the read
    // after it runs under, whichever permission covers the diff.
    let enabled = every_permission("enabled");
    for command in [
        format!("git diff --output=.git/config HEAD; {ANCESTOR}"),
        format!("git log -1 --output=.git/config; git worktree list; {ANCESTOR}"),
    ] {
        let result = decide(&root, &project, "omp", &command, &enabled);
        assert_ne!(
            result.decision, "allow",
            "{command}: {}",
            result.reason_code
        );
    }
}
