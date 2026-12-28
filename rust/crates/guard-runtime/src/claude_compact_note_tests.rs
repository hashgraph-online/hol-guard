use std::io::Cursor;

use serde_json::{json, Value};

use super::{runs_tests, Session, LONGEST_LINE, MESSAGES_BUDGET};

fn session(rows: &[Value]) -> Session {
    let lines: Vec<String> = rows.iter().map(Value::to_string).collect();
    Session::read(Cursor::new(lines.join("\n")))
}

fn said(text: &str) -> Value {
    json!({"type": "user", "message": {"content": text}})
}

fn used(id: &str, name: &str, input: Value) -> Value {
    json!({"type": "assistant", "message": {"content": [
        {"type": "tool_use", "id": id, "name": name, "input": input}]}})
}

fn answered(id: &str, output: &str, failed: bool) -> Value {
    json!({"type": "user", "toolUseResult": {}, "message": {"content": [
        {"type": "tool_result", "tool_use_id": id, "content": output, "is_error": failed}]}})
}

#[test]
fn the_users_messages_come_back_once_and_in_order() {
    let mut summary = said("A summary of the work.");
    summary["isCompactSummary"] = json!(true);
    let mut aside = said("A question from a helper.");
    aside["isSidechain"] = json!(true);
    let note = session(&[
        said("Prices are in cents. Keep the old names."),
        summary,
        aside,
        said("<command-name>/clear</command-name>"),
        said("Keep the old names. Now add a total."),
    ])
    .messages_note()
    .unwrap();
    let lines: Vec<&str> = note.lines().skip(1).collect();
    assert_eq!(
        lines,
        [
            "- Prices are in cents. Keep the old names.",
            "- Now add a total."
        ]
    );
}

#[test]
fn long_messages_are_cut_so_short_ones_stay_whole() {
    let long = format!("Start {} end", "é".repeat(20_000));
    let note = session(&[said(&long), said("Use tabs.")])
        .messages_note()
        .unwrap();
    assert!(note.ends_with("- Use tabs."), "short message lost");
    assert!(note.contains(" … "));
    assert!(note.chars().count() < MESSAGES_BUDGET + 200);
}

#[test]
fn the_newest_messages_stay_when_not_all_fit() {
    let rows: Vec<Value> = (0..400)
        .map(|n| said(&format!("Rule {n} {}", "word ".repeat(30))))
        .collect();
    let note = session(&rows).messages_note().unwrap();
    assert!(note.contains("- Rule 399 "));
    assert!(!note.contains("- Rule 0 "));
    assert!(note.chars().count() < MESSAGES_BUDGET + 200);
}

#[test]
fn the_job_note_shows_changed_lines_the_last_test_and_reads() {
    let note = session(&[
        said("Fix the total."),
        used(
            "1",
            "Read",
            json!({"file_path": "a.py", "offset": 5, "limit": 10}),
        ),
        answered("1", "text", false),
        used(
            "2",
            "Edit",
            json!({"file_path": "a.py",
            "old_string": "def f():\n    x = 1\n    return x",
            "new_string": "def f():\n    x = 2\n    return x"}),
        ),
        answered("2", "ok", false),
        used(
            "3",
            "Edit",
            json!({"file_path": "b.py", "old_string": "p", "new_string": "q"}),
        ),
        answered("3", "no match", true),
        used(
            "4",
            "Bash",
            json!({"command": "cd w && python3 -m pytest -q"}),
        ),
        answered("4", "1 failed", true),
    ])
    .job_note()
    .unwrap();
    assert!(
        note.contains("- a.py:\n  -     x = 1\n  +     x = 2\n"),
        "{note}"
    );
    assert!(!note.contains("b.py"), "a failed edit is not in the file");
    assert!(note.contains("`cd w && python3 -m pytest -q`\nIt ended with:\n  1 failed"));
    assert!(note.ends_with("Already read: a.py (5-14)"), "{note}");
}

#[test]
fn a_new_message_starts_a_new_job() {
    let rows = [
        said("Write the file."),
        used(
            "1",
            "Write",
            json!({"file_path": "a.py", "content": "x\ny\n"}),
        ),
        answered("1", "ok", false),
    ];
    let note = session(&rows).job_note().unwrap();
    assert!(note.contains("- a.py: new file, 2 lines"), "{note}");
    let mut next = rows.to_vec();
    next.push(said("Now something else."));
    assert_eq!(session(&next).job_note(), None);
}

#[test]
fn an_added_line_beside_equal_lines_is_shown_once() {
    let note = session(&[
        said("Add one."),
        used(
            "1",
            "Edit",
            json!({"file_path": "a", "old_string": "x\nx", "new_string": "x\nx\nx"}),
        ),
        answered("1", "ok", false),
    ])
    .job_note()
    .unwrap();
    assert!(note.ends_with("- a:\n  + x"), "{note}");
}

#[test]
fn unreadable_and_huge_lines_are_skipped() {
    let huge = "z".repeat(usize::try_from(LONGEST_LINE).unwrap() + 10);
    let text = format!("not json\n{}\n{}\n", said(&huge), said("Use tabs."));
    let session = Session::read(Cursor::new(text));
    assert_eq!(session.messages, ["Use tabs."]);
}

#[test]
fn a_session_without_messages_or_work_gives_nothing() {
    let session = session(&[]);
    assert_eq!(session.messages_note(), None);
    assert_eq!(session.job_note(), None);
}

#[test]
fn test_commands_are_told_from_other_commands() {
    for command in [
        "pytest -q",
        "cd w && .venv/bin/pytest",
        "cargo test -p x",
        "npm run test",
        "node --test",
        "python3 tests/check_all.py",
    ] {
        assert!(runs_tests(command), "{command}");
    }
    for command in [
        "ls tests",
        "cargo build",
        "python3 main.py",
        "git status",
        "npm run build",
    ] {
        assert!(!runs_tests(command), "{command}");
    }
}
