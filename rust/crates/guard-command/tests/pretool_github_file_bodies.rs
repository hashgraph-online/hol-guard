#![cfg(unix)]
//! Editing the title or body of an issue or pull request on the work tree's
//! own repository, and opening a pull request whose body comes from a checked
//! file, are allowed by default. A `gh api` write may read its body from a
//! file with `-F body=@path`. Each body file must be a plain file in the work
//! tree or a private temporary directory, and every text must carry no
//! credential shape. Anything else keeps the review.

use crate::git_helper_fixture as fixture;
use fixture::FixtureCleanup;
use serde_json::json;
use std::path::{Path, PathBuf};

fn checkout(label: &str) -> (PathBuf, FixtureCleanup) {
    let root = std::env::temp_dir().join(format!(
        "guard-gh-file-bodies-{label}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&root);
    let project = root.join("project");
    std::fs::create_dir_all(project.join(".tmp")).unwrap();
    for arguments in [
        &["init", "--quiet"][..],
        &[
            "remote",
            "add",
            "origin",
            "https://github.com/example-org/app-portal.git",
        ][..],
    ] {
        let status = std::process::Command::new("git")
            .arg("-C")
            .arg(&project)
            .args(arguments)
            .env_clear()
            .env("PATH", std::env::var("PATH").unwrap())
            .env("HOME", &root)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .status()
            .unwrap();
        assert!(status.success(), "git {arguments:?}");
    }
    std::fs::write(
        project.join("pr-body.md"),
        "## Summary\n\nThe parser now rejects empty input.\n",
    )
    .unwrap();
    std::fs::write(project.join(".tmp/notes.md"), "Fixed in the latest push.\n").unwrap();
    // Outside the checkout in a directory others can write, so neither the
    // work tree nor the private temporary rule covers it on any platform.
    let shared = root.join("shared");
    std::fs::create_dir_all(&shared).unwrap();
    std::fs::set_permissions(&shared, std::os::unix::fs::PermissionsExt::from_mode(0o777)).unwrap();
    std::fs::write(
        shared.join("outside.md"),
        "Notes kept outside the checkout.\n",
    )
    .unwrap();
    // A credential shape assembled at run time.
    let shaped = format!("Use ghp_{} to reach the mirror.\n", "a1B2c3D4e5".repeat(4));
    std::fs::write(project.join("leak.md"), shaped).unwrap();
    std::os::unix::fs::symlink(shared.join("outside.md"), project.join("linked.md")).unwrap();
    let root = root.canonicalize().unwrap();
    (root.clone(), FixtureCleanup(root))
}

fn decide(
    root: &Path,
    harness: &str,
    command: &str,
    controls: &guard_command::native_command_controls::CompiledNativeCommandControls,
) -> String {
    let result = fixture::evaluate_pre_tool_envelope_with_context(
        harness,
        "PreToolUse",
        &json!({"tool_name":"bash", "tool_input":{"command":command}}),
        Some(controls),
        None,
        root.to_str(),
        root.join("project").to_str(),
    );
    format!("{} {}", result.decision, result.reason_code)
}

const ALLOWED: [&str; 13] = [
    "gh pr edit 12 --body-file pr-body.md",
    "gh pr edit 12 --repo example-org/app-portal --body-file pr-body.md",
    "gh pr edit 12 --title 'fix: reject empty input'",
    "gh pr edit --title 'fix: reject empty input' --body 'Summary of the change.'",
    "gh issue edit 7 -t 'Parser accepts empty input' -F .tmp/notes.md",
    "gh pr create --base main --head topic --title 'fix: reject empty input' --body-file pr-body.md",
    "gh pr create --draft --title 'fix: reject empty input' -F .tmp/notes.md --repo example-org/app-portal",
    "gh api -X PATCH repos/example-org/app-portal/pulls/12 -F body=@pr-body.md --jq .head.sha",
    "gh api -X PATCH repos/example-org/app-portal/issues/7 -f title='Parser accepts empty input' -f body='Steps below.'",
    "gh api repos/example-org/app-portal/issues/12/comments -F body=@.tmp/notes.md --jq .html_url",
    "gh api repos/example-org/app-portal/pulls/12/comments/345/replies -F body=@.tmp/notes.md",
    "gh api repos/example-org/app-portal/issues/12/comments -Fbody=@pr-body.md",
    "gh api -X PATCH repos/example-org/app-portal/pulls/12 --field=body=@pr-body.md",
];

#[test]
fn own_repository_title_and_body_edits_are_allowed() {
    let (root, _cleanup) = checkout("allow");
    for controls in [
        fixture::github_controls("default"),
        fixture::every_permission_enabled(),
    ] {
        for harness in ["qoder", "claude-code", "codex", "omp"] {
            for command in ALLOWED {
                let decision = decide(&root, harness, command, &controls);
                assert!(
                    decision.starts_with("allow"),
                    "{harness}: {command}: {decision}"
                );
            }
        }
    }
}

#[test]
fn other_repositories_files_and_fields_keep_the_review() {
    let (root, _cleanup) = checkout("review");
    let controls = fixture::github_controls("default");
    for command in [
        "gh pr edit 12 --repo other-org/app-portal --body-file pr-body.md",
        "gh pr edit 12 --body-file leak.md",
        "gh pr edit 12 --body-file ../shared/outside.md",
        "gh pr edit 12 --body-file linked.md",
        "gh pr edit 12 --body-file ~/shared/outside.md",
        "gh pr edit 12 --body-file .git/config",
        "gh pr edit 12 --body-file - < ../shared/outside.md",
        "gh pr edit 12 --add-label bug --body 'Summary.'",
        "gh pr edit 12 --base release --title 'fix: x'",
        "gh issue edit 7 8 --title 'Parser accepts empty input'",
        "GH_REPO=other-org/app-portal gh pr edit 12 --body 'Summary.'",
        "GH_HOST=example.invalid gh pr edit 12 --repo example-org/app-portal --body 'Summary.'",
        "gh pr create --title 'fix: x' --body-file leak.md",
        "gh pr create --title 'fix: x' --body-file ../shared/outside.md",
        "gh pr create --title 'fix: x' --body-file pr-body.md --repo other-org/app-portal",
        "gh pr create --title 'fix: x' --body-file pr-body.md --template t.md",
        "gh api -X PATCH repos/example-org/app-portal/pulls/12 -f state=closed",
        "gh api -X PATCH repos/example-org/app-portal/pulls/12 -f body='Summary.' -f base=release",
        "gh api -X PATCH repos/other-org/app-portal/pulls/12 -F body=@pr-body.md",
        "gh api -X PATCH repos/example-org/app-portal/pulls/12 -F body=@leak.md",
        "gh api -X PATCH repos/example-org/app-portal/pulls/12 -F body=@../shared/outside.md",
        "gh api -X DELETE repos/example-org/app-portal/issues/7",
        "gh api repos/example-org/app-portal/issues/12/comments -F body=@linked.md",
        "gh api graphql -F query=@.tmp/notes.md",
        "gh api repos/example-org/app-portal/issues/12/comments -F body=@\"$HOME/notes.md\"",
        "gh api -X PATCH repos/example-org/app-portal/pulls/12 -F body=@pr-body.md -f title=\"$USER\"",
        "gh pr edit 12 --title \"$USER\" --body-file pr-body.md",
    ] {
        let decision = decide(&root, "qoder", command, &controls);
        assert!(!decision.starts_with("allow"), "{command}: {decision}");
    }
}

#[test]
fn a_proposal_title_carrying_a_secret_shape_keeps_the_review() {
    let (root, _cleanup) = checkout("title");
    let controls = fixture::github_controls("default");
    // An unnamed 64-character hex value, assembled at run time.
    let hex = "0123456789abcdef".repeat(4);
    for command in [
        format!("gh pr create --title '{hex}' --body-file pr-body.md"),
        format!("gh pr create --title='{hex}' -F .tmp/notes.md"),
        format!("gh pr create -t '{hex}' --body-file pr-body.md"),
    ] {
        let decision = decide(&root, "qoder", &command, &controls);
        assert!(!decision.starts_with("allow"), "{command}: {decision}");
    }
}
