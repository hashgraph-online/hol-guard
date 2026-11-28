#![cfg(unix)]
//! Claude Code asks the agent to save each memory as one Markdown note in
//! `~/.claude/projects/<project>/memory`. Writing or editing such a topic note
//! needs no review, by the host write tools and by a heredoc. The folder's
//! `MEMORY.md` index, which Claude Code loads into every session, and every
//! other file below `~/.claude` keep their review.

use guard_command::pretool::evaluate_pre_tool_envelope_with_context;
use guard_contracts::PreToolResultV1;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

const MEMORY: &str = ".claude/projects/-work-example-app/memory";

struct Fixture {
    root: PathBuf,
    home: PathBuf,
    workspace: PathBuf,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn write(path: PathBuf, text: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, text).unwrap();
}

fn fixture(name: &str) -> Fixture {
    // Avoid macOS's protected /private/var temporary root.
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/pretool-claude-memory-note-writes")
        .join(format!("{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let home = root.join("home");
    write(home.join("work/example-app/README.md"), "# App\n");
    write(
        home.join(MEMORY).join("MEMORY.md"),
        "- [Review flow](review-flow.md)\n",
    );
    write(
        home.join(MEMORY).join("review-flow.md"),
        "---\nname: review-flow\n---\n",
    );
    write(
        home.join(".claude/projects/-work-example-app/session.jsonl"),
        "{}\n",
    );
    write(home.join(".claude/settings.json"), "{}\n");
    write(home.join(".claude/CLAUDE.md"), "# Instructions\n");
    let root = std::fs::canonicalize(&root).unwrap();
    Fixture {
        home: root.join("home"),
        workspace: root.join("home/work/example-app"),
        root,
    }
}

fn run(f: &Fixture, tool: &str, input: Value) -> PreToolResultV1 {
    evaluate_pre_tool_envelope_with_context(
        "claude-code",
        "PreToolUse",
        &json!({"tool_name": tool, "tool_input": input}),
        None,
        None,
        f.home.to_str(),
        f.workspace.to_str(),
    )
}

fn write_note(f: &Fixture, path: &str) -> PreToolResultV1 {
    run(
        f,
        "Write",
        json!({"file_path": path, "content": "---\nname: release-steps\n---\n\nRun the checks first.\n"}),
    )
}

fn edit_note(f: &Fixture, path: &str) -> PreToolResultV1 {
    run(
        f,
        "Edit",
        json!({"file_path": path, "old_string": "review-flow", "new_string": "review-steps"}),
    )
}

fn allowed(result: &PreToolResultV1) -> bool {
    result.minimum_action == "allow"
}

#[test]
fn claude_code_saves_and_edits_a_topic_note_in_its_memory_folder() {
    let f = fixture("allowed");
    let memory = f.home.join(MEMORY);
    let memory = memory.display();
    for path in [
        format!("{memory}/release-steps.md"),
        format!("~/{MEMORY}/release-steps.md"),
        format!("{memory}/Release Steps.md"),
        // An existing note is rewritten the same way.
        format!("{memory}/review-flow.md"),
    ] {
        let result = write_note(&f, &path);
        assert!(allowed(&result), "{path}: {}", result.reason);
    }
    let note = format!("{memory}/review-flow.md");
    let result = edit_note(&f, &note);
    assert!(allowed(&result), "edit {note}: {}", result.reason);
}

#[test]
fn the_memory_index_and_the_rest_of_the_claude_home_keep_their_review() {
    let f = fixture("held");
    let home = f.home.display();
    let memory = f.home.join(MEMORY);
    let memory = memory.display();
    for path in [
        // Loaded into every session of the project.
        format!("{memory}/MEMORY.md"),
        format!("{memory}/memory.md"),
        format!("{memory}/CLAUDE.md"),
        format!("{memory}/.hidden.md"),
        format!("{memory}/notes.txt"),
        format!("{memory}/settings.json"),
        format!("{memory}/archive/old-note.md"),
        format!("{memory}/../review-flow.md"),
        format!("{memory}/../session.jsonl"),
        format!("{home}/.claude/projects/-work-example-app/session.jsonl"),
        format!("{home}/.claude/projects/-work-example-app/review-flow.md"),
        format!("{home}/.claude/settings.json"),
        format!("{home}/.claude/CLAUDE.md"),
        format!("{home}/.claude/memory/review-flow.md"),
        format!("{home}/.claude/hooks/review-flow.md"),
    ] {
        let result = write_note(&f, &path);
        assert!(!allowed(&result), "{path}");
    }
    let index = format!("{memory}/MEMORY.md");
    assert!(!allowed(&edit_note(&f, &index)), "edit {index}");
}

#[test]
fn a_memory_folder_reached_through_a_link_keeps_its_review() {
    let f = fixture("linked");
    let elsewhere = f.root.join("elsewhere");
    std::fs::create_dir_all(&elsewhere).unwrap();
    let project = f.home.join(".claude/projects/-work-linked-app");
    std::fs::create_dir_all(&project).unwrap();
    std::os::unix::fs::symlink(&elsewhere, project.join("memory")).unwrap();
    let path = format!("{}/memory/release-steps.md", project.display());
    assert!(!allowed(&write_note(&f, &path)), "{path}");
}
