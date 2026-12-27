use std::fs;

use guard_undo_journal::restore::{restore, Selection};
use guard_undo_journal::store::Journal;
use guard_undo_journal::Budget;
use serde_json::{json, Map, Value};

use super::*;

fn in_a_minute() -> std::time::Instant {
    std::time::Instant::now() + std::time::Duration::from_secs(60)
}

fn payload(value: Value) -> Map<String, Value> {
    value.as_object().cloned().unwrap()
}

#[test]
fn a_file_tool_names_the_path_in_its_arguments() {
    let call = payload(json!({
        "tool_name": "Write",
        "tool_input": {"file_path": "/w/src/a.txt", "content": "x"},
    }));
    assert_eq!(named_paths(&call), vec!["/w/src/a.txt".to_owned()]);
    let call = payload(json!({
        "tool_name": "edit",
        "arguments": {"path": "src/b.txt"},
    }));
    assert_eq!(named_paths(&call), vec!["src/b.txt".to_owned()]);
}

#[test]
fn a_tool_that_writes_no_file_names_no_path() {
    for tool in ["Read", "Bash", "Glob", "WebFetch", "mcp__server__write"] {
        let call = payload(json!({
            "tool_name": tool,
            "tool_input": {"file_path": "/w/a.txt", "command": "x"},
        }));
        assert!(named_paths(&call).is_empty(), "{tool}");
    }
}

#[test]
fn an_apply_patch_body_names_every_file_it_touches() {
    let call = payload(json!({
        "tool_name": "apply_patch",
        "tool_input": {"command": concat!(
            "*** Begin Patch\n*** Add File: new.txt\n+a\n",
            "*** Update File: src/lib.txt\n*** Move to: src/moved.txt\n@@\n-a\n+b\n",
            "*** Delete File: old.txt\n*** End Patch\n"
        )},
    }));
    assert_eq!(
        named_paths(&call),
        vec![
            "new.txt".to_owned(),
            "old.txt".to_owned(),
            "src/lib.txt".to_owned(),
            "src/moved.txt".to_owned()
        ]
    );
}

#[test]
fn only_paths_inside_the_workspace_are_named_to_the_journal() {
    let workspace = tempfile::tempdir().unwrap();
    let root = fs::canonicalize(workspace.path()).unwrap();
    let inside = root.join("src/a.txt").to_string_lossy().into_owned();
    let paths = vec![
        inside,
        "docs/../docs/b.txt".to_owned(),
        "../outside.txt".to_owned(),
        "/etc/hosts".to_owned(),
        ".".to_owned(),
    ];
    let named = inside_workspace(workspace.path(), None, &paths);
    let named: Vec<String> = named
        .into_iter()
        .map(|bytes| String::from_utf8(bytes).unwrap())
        .collect();
    assert_eq!(named, vec!["src/a.txt".to_owned(), "docs/b.txt".to_owned()]);
}

#[test]
fn a_relative_path_is_read_from_the_calls_working_directory() {
    let workspace = tempfile::tempdir().unwrap();
    let root = fs::canonicalize(workspace.path()).unwrap();
    let cwd = root.join("pkg");
    let named = inside_workspace(workspace.path(), Some(&cwd), &["a.txt".to_owned()]);
    assert_eq!(named, vec![b"pkg/a.txt".to_vec()]);
}

#[test]
fn an_allowed_write_is_kept_before_it_happens_and_restores() {
    let home = tempfile::tempdir().unwrap();
    let workspace = tempfile::tempdir().unwrap();
    let root = fs::canonicalize(workspace.path()).unwrap();
    fs::write(root.join("notes.txt"), b"before").unwrap();
    let call = payload(json!({
        "tool_name": "Write",
        "session_id": "native-session",
        "cwd": root.to_string_lossy(),
        "tool_input": {"file_path": "notes.txt", "content": "after"},
    }));
    assert!(keep(home.path(), &root, &call, in_a_minute()));
    // The tool then writes the file.
    fs::write(root.join("notes.txt"), b"after").unwrap();

    let journal = Journal::open(home.path()).unwrap();
    let session = Journal::session_digest("native-session");
    restore(&journal, &Selection::Session(session), Budget::default()).unwrap();
    assert_eq!(fs::read(root.join("notes.txt")).unwrap(), b"before");
}

#[test]
fn a_new_file_is_kept_as_absent_so_a_restore_removes_it() {
    let home = tempfile::tempdir().unwrap();
    let workspace = tempfile::tempdir().unwrap();
    let root = fs::canonicalize(workspace.path()).unwrap();
    let call = payload(json!({
        "tool_name": "Write",
        "session_id": "native-session-new",
        "tool_input": {
            "file_path": root.join("created.txt").to_string_lossy(),
            "content": "new",
        },
    }));
    assert!(keep(home.path(), &root, &call, in_a_minute()));
    fs::write(root.join("created.txt"), b"new").unwrap();

    let journal = Journal::open(home.path()).unwrap();
    let session = Journal::session_digest("native-session-new");
    restore(&journal, &Selection::Session(session), Budget::default()).unwrap();
    assert!(!root.join("created.txt").exists());
}

#[test]
fn a_write_outside_the_workspace_or_by_another_tool_keeps_nothing() {
    let home = tempfile::tempdir().unwrap();
    let workspace = tempfile::tempdir().unwrap();
    let root = fs::canonicalize(workspace.path()).unwrap();
    let outside = payload(json!({
        "tool_name": "Write",
        "session_id": "native-session-out",
        "tool_input": {"file_path": "/tmp/not-the-workspace.txt", "content": "x"},
    }));
    assert!(!keep(home.path(), &root, &outside, in_a_minute()));
    let other = payload(json!({
        "tool_name": "Read",
        "session_id": "native-session-out",
        "tool_input": {"file_path": root.join("a.txt").to_string_lossy()},
    }));
    assert!(!keep(home.path(), &root, &other, in_a_minute()));
}

#[test]
fn a_call_with_no_session_still_has_a_journal_key() {
    let home = tempfile::tempdir().unwrap();
    let workspace = tempfile::tempdir().unwrap();
    let root = fs::canonicalize(workspace.path()).unwrap();
    fs::write(root.join("a.txt"), b"kept").unwrap();
    let call = payload(json!({
        "tool_name": "edit",
        "tool_input": {"path": root.join("a.txt").to_string_lossy()},
    }));
    assert!(keep(home.path(), &root, &call, in_a_minute()));
}

#[test]
fn a_hashline_edit_names_the_files_in_its_headers() {
    let call = payload(json!({"tool_name": "edit", "tool_input": {
        "input": "[src/a.ts#0AC4]\nPUT 1.=1:\n+export const a = 3;\n[src/b.ts#1B2C]\nPUT <1:\n+import './a';\n"
    }}));
    assert_eq!(named_paths(&call), ["src/a.ts", "src/b.ts"]);
}

#[test]
fn a_hook_with_no_time_left_keeps_nothing_and_changes_no_decision() {
    let home = tempfile::tempdir().unwrap();
    let workspace = tempfile::tempdir().unwrap();
    let root = fs::canonicalize(workspace.path()).unwrap();
    fs::write(root.join("a.txt"), b"before").unwrap();
    let call = payload(json!({"tool_name": "Write", "tool_input": {
        "file_path": root.join("a.txt").to_str().unwrap(), "content": "after"
    }}));
    let spent = std::time::Instant::now();
    assert!(!keep(home.path(), &root, &call, spent));
    assert!(keep(home.path(), &root, &call, in_a_minute()));
}
