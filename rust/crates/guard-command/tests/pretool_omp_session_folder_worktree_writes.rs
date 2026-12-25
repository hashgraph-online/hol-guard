//! A session opened on a folder of checkouts is not itself a repository. A
//! `git worktree add /tmp/<name>` checkout of one of those repositories is the
//! same work, so Oh My Pi writes and edits there pass the same write proof as
//! writes inside the folder. A worktree of a repository outside the folder, or
//! a "folder" that holds the home directory, proves nothing and keeps its
//! review.

#[path = "support/plain_paths.rs"]
mod plain_paths;
use std::path::{Path, PathBuf};

use guard_command::pretool::evaluate_pre_tool_envelope_with_context;
use guard_contracts::PreToolResultV1;
use serde_json::{json, Value};

struct Layout {
    root: PathBuf,
    home: PathBuf,
    folder: PathBuf,
}

impl Drop for Layout {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn layout(label: &str) -> Layout {
    let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "session-folder-wt-{label}-{}-{}",
        std::process::id(),
        crate::unique_nanos::unique_nanos()
    ));
    let home = root.join("home");
    let folder = home.join("projects");
    std::fs::create_dir_all(&folder).unwrap();
    Layout {
        root: plain_paths::canonicalize(&root).unwrap(),
        home: plain_paths::canonicalize(&home).unwrap(),
        folder: plain_paths::canonicalize(&folder).unwrap(),
    }
}

/// A repository at `repository` with a registered linked worktree at `tree`
/// holding `src/one.ts` and `src/two.ts`.
fn linked_worktree(repository: &Path, tree: &Path) {
    let common = repository.join(".git");
    let admin = common.join("worktrees/feature");
    for path in [
        &admin,
        &common.join("objects"),
        &common.join("refs"),
        &tree.join("src"),
    ] {
        std::fs::create_dir_all(path).unwrap();
    }
    std::fs::write(common.join("HEAD"), "ref: refs/heads/main\n").unwrap();
    std::fs::write(
        common.join("config"),
        "[core]\n\trepositoryformatversion = 0\n",
    )
    .unwrap();
    std::fs::write(admin.join("HEAD"), "ref: refs/heads/feature\n").unwrap();
    std::fs::write(admin.join("commondir"), "../..\n").unwrap();
    std::fs::write(
        admin.join("gitdir"),
        format!("{}\n", tree.join(".git").display()),
    )
    .unwrap();
    std::fs::write(tree.join(".git"), format!("gitdir: {}\n", admin.display())).unwrap();
    std::fs::write(tree.join("src/one.ts"), "export const one = 1;\n").unwrap();
    std::fs::write(tree.join("src/two.ts"), "export const two = 2;\n").unwrap();
}

fn omp(home: &Path, cwd: &Path, tool: &str, input: Value) -> PreToolResultV1 {
    evaluate_pre_tool_envelope_with_context(
        "omp",
        "PreToolUse",
        &json!({"hook_event_name": "PreToolUse", "tool_name": tool, "tool_input": input}),
        None,
        None,
        home.to_str(),
        cwd.to_str(),
    )
}

fn write(home: &Path, cwd: &Path, tree: &Path) -> PreToolResultV1 {
    let path = tree.join("src/one.ts");
    omp(
        home,
        cwd,
        "write",
        json!({"path": path, "content": "export const one = 2;\n"}),
    )
}

fn two_file_edit(home: &Path, cwd: &Path, tree: &Path) -> PreToolResultV1 {
    let one = tree.join("src/one.ts");
    let two = tree.join("src/two.ts");
    let input = format!(
        "[{}#5C1A]\nPUT >$:\n+export const extra = 3;\n[{}#7D2B]\nPUT >$:\n+export const extra = 4;\n",
        one.display(),
        two.display()
    );
    omp(
        home,
        cwd,
        "edit",
        json!({"input": input, "paths": [one, two]}),
    )
}

#[test]
fn writes_into_a_worktree_of_a_repository_in_the_session_folder_are_routine() {
    let layout = layout("inside");
    let tree = layout.root.join("scratch/feature");
    linked_worktree(&layout.folder.join("app"), &tree);
    for result in [
        write(&layout.home, &layout.folder, &tree),
        two_file_edit(&layout.home, &layout.folder, &tree),
    ] {
        assert_eq!(result.minimum_action, "allow", "{}", result.reason_code);
    }
}

#[test]
fn a_worktree_of_a_repository_outside_the_session_folder_keeps_its_review() {
    let layout = layout("outside");
    let tree = layout.root.join("scratch/feature");
    linked_worktree(&layout.root.join("elsewhere/app"), &tree);
    assert_ne!(
        write(&layout.home, &layout.folder, &tree).minimum_action,
        "allow"
    );
    assert_ne!(
        two_file_edit(&layout.home, &layout.folder, &tree).minimum_action,
        "allow"
    );
}

#[test]
fn a_session_folder_holding_the_home_directory_proves_nothing() {
    let layout = layout("home");
    let tree = layout.root.join("scratch/feature");
    linked_worktree(&layout.folder.join("app"), &tree);
    // The session runs from the home directory itself: every repository on
    // the machine would count as "in the folder".
    assert_ne!(
        write(&layout.home, &layout.home, &tree).minimum_action,
        "allow"
    );
    assert_ne!(
        two_file_edit(&layout.home, &layout.home, &tree).minimum_action,
        "allow"
    );
}
