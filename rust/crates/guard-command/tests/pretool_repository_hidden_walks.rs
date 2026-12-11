#![cfg(unix)]
//! Names-only recursive listings rooted at a repository's own hidden
//! directory: `ls -R .github`, `tree .husky`, `find .next/static -type f`,
//! and a directory-listing tool pointed at `.next`. A one-level listing of
//! the same directory already proceeds; recursion prints more names and
//! still no content. Agent state, the Git directory, a linked root, a link
//! below the root and a credential-named descendant keep their review, and content searches do
//! not take the route.
use guard_command::pretool::{evaluate_pre_tool_envelope_with_execution_context, PathContext};
use serde_json::{json, Value};
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

fn write(path: PathBuf, text: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, text).unwrap();
}

struct FixtureRoot(PathBuf);

impl Drop for FixtureRoot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A home holding one checkout with the hidden folders a web project keeps.
/// The root stays below the target directory: `$TMPDIR` on macOS resolves
/// under `/private/var`, which the sensitive-root screen rejects.
fn checkout() -> (FixtureRoot, PathBuf, PathBuf) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/pretool-repository-hidden-walks")
        .join(format!(
            "home-{}-{}",
            std::process::id(),
            crate::unique_nanos::unique_nanos()
        ));
    std::fs::create_dir_all(root.parent().unwrap()).unwrap();
    std::fs::create_dir(&root).unwrap();
    let fixture = FixtureRoot(root);
    let home = fixture.0.join("home");
    let project = home.join("work/storefront");
    write(project.join("src/app.ts"), "export {};\n");
    write(project.join(".next/BUILD_ID"), "synthetic\n");
    write(project.join(".next/static/chunks/main.js"), "0;\n");
    write(project.join(".next/static/css/app.css"), "a{}\n");
    write(project.join(".github/workflows/ci.yml"), "on: push\n");
    write(project.join(".github/CODEOWNERS"), "* @example-org/team\n");
    write(project.join(".husky/pre-commit"), "#!/bin/sh\n");
    write(project.join(".agents/skills/review/SKILL.md"), "# Review\n");
    write(project.join(".turbo/cache/secrets.json"), "{}\n");
    write(home.join(".ssh/config"), "Host example\n");
    symlink(home.join(".ssh"), project.join(".vendor")).unwrap();
    // A link planted below an otherwise ordinary hidden root.
    write(project.join(".storybook/public/logo.svg"), "<svg/>\n");
    symlink(home.join(".ssh"), project.join(".storybook/assets")).unwrap();
    // A space-led twin of `.next` that leads outside the checkout.
    write(home.join(".ssh/static/notes.txt"), "synthetic\n");
    symlink(home.join(".ssh"), project.join(" .next")).unwrap();
    let status = std::process::Command::new("git")
        .args(["init", "-q"])
        .current_dir(&project)
        .status()
        .unwrap();
    assert!(status.success());
    let home = std::fs::canonicalize(home).unwrap();
    let project = std::fs::canonicalize(project).unwrap();
    (fixture, home, project)
}

fn decision(harness: &str, tool: &str, input: Value, home: &Path, cwd: &Path) -> String {
    evaluate_pre_tool_envelope_with_execution_context(
        harness,
        "PreToolUse",
        &json!({
            "hook_event_name": "PreToolUse",
            "tool_name": tool,
            "tool_input": input,
            "cwd": cwd.to_str().unwrap(),
        }),
        None,
        None,
        PathContext {
            home_dir: home.to_str(),
            cwd: cwd.to_str(),
            ..Default::default()
        },
        None,
    )
    .minimum_action
    .to_string()
}

fn shell(home: &Path, cwd: &Path, command: &str) -> [(&'static str, String); 2] {
    [("claude-code", "Bash"), ("codex", "Bash")].map(|(harness, tool)| {
        (
            harness,
            decision(harness, tool, json!({"command": command}), home, cwd),
        )
    })
}

fn listing_tool(home: &Path, cwd: &Path, directory: &str) -> String {
    let target = cwd.join(directory);
    decision(
        "grok",
        "list_dir",
        json!({"target_directory": target.to_str().unwrap()}),
        home,
        cwd,
    )
}

#[test]
fn a_names_only_walk_of_a_repository_hidden_folder_proceeds() {
    let (_fixture, home, project) = checkout();
    for command in [
        "ls -R .github",
        "ls -R ../storefront/.github",
        "find ../storefront/.next/static -type f",
        "tree .github",
        "ls -R .next/static",
        "ls -laR .next/static",
        "tree .husky",
        "find .next/static -type f",
        "find .next/static -type f | wc -l",
        "find .next -name '*.js' | head -20",
        "ls -R .next/static && find .github -type f",
        // The link-free part of a hidden root that holds a link elsewhere.
        "ls -lR .storybook/public",
    ] {
        for (harness, action) in shell(&home, &project, command) {
            assert_eq!(action, "allow", "{harness}: {command}");
        }
    }
    for directory in [".next", ".next/static", ".github"] {
        assert_eq!(
            listing_tool(&home, &project, directory),
            "allow",
            "{directory}"
        );
    }
}

#[test]
fn a_guarded_or_linked_hidden_root_keeps_its_review() {
    let (_fixture, home, project) = checkout();
    for command in [
        // Agent state inside a checkout stays guarded.
        "ls -R .agents",
        // The repository's administrative directory.
        "ls -R .git",
        "ls -R ../storefront/.git",
        "ls -R ../storefront/.agents",
        "find .git -type f",
        // A credential-named file below the root still holds the walk.
        "ls -R .turbo",
        "find .turbo -type f",
        // A linked root resolves outside the checkout.
        "ls -R .vendor",
        "find .vendor/ -type f",
        // A link below the root would print where it points.
        "ls -lR .storybook",
        "find .storybook",
        // The screen trims an operand; the listing would not.
        "ls -R ' .next/static'",
        "find ' .next/static' -type f",
        // A content search is not a names-only listing.
        "grep -r token .next",
    ] {
        for (harness, action) in shell(&home, &project, command) {
            assert_ne!(action, "allow", "{harness}: {command}");
        }
    }
    for directory in [".agents", ".git", ".turbo", ".vendor", ".storybook"] {
        assert_ne!(
            listing_tool(&home, &project, directory),
            "allow",
            "{directory}"
        );
    }
}

/// A `.git` pointer below the root can name a visible folder beside it as its
/// administrative folder. The walk skips the hidden pointer, so it has to be
/// read before the folder's `HEAD`, `config` and `refs` are listed as plain
/// names. A pointer that names a folder outside the listed tree changes
/// nothing.
#[test]
fn a_nested_git_pointer_into_the_listed_tree_keeps_its_review() {
    let (_fixture, home, project) = checkout();
    write(project.join(".github/vendored/.git"), "gitdir: ../../src\n");
    write(project.join(".github/vendored/index.js"), "0;\n");
    // A submodule-style pointer into a hidden folder the listing skips.
    write(
        project.join(".github/module/.git"),
        "gitdir: ../.modules/module\n",
    );
    write(
        project.join(".github/.modules/module/HEAD"),
        "ref: refs/heads/main\n",
    );
    for command in ["ls -R .github", "ls -R ../storefront/.github"] {
        for (harness, action) in shell(&home, &project, command) {
            assert_eq!(action, "allow", "{harness}: {command}");
        }
    }
    write(project.join(".next/project/.git"), "gitdir: ../admin\n");
    write(project.join(".next/admin/HEAD"), "ref: refs/heads/main\n");
    write(project.join(".next/admin/config"), "[core]\n");
    std::fs::create_dir_all(project.join(".next/admin/objects")).unwrap();
    std::fs::create_dir_all(project.join(".next/admin/refs")).unwrap();
    for command in [
        "ls -R .next",
        "ls -R ../storefront/.next",
        "tree .next",
        "find .next -type f",
    ] {
        for (harness, action) in shell(&home, &project, command) {
            assert_ne!(action, "allow", "{harness}: {command}");
        }
    }
    assert_ne!(listing_tool(&home, &project, ".next"), "allow");
}
