use std::io::Cursor;

use serde_json::{json, Value};

use super::{runs_tests, units, Session, LONGEST_LINE, MESSAGES_BUDGET};

const ROOM: usize = 5_000;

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
fn the_users_messages_come_back_in_order_with_the_last_word_kept() {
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
    .messages_note(MESSAGES_BUDGET)
    .unwrap();
    let lines: Vec<&str> = note.lines().skip(1).collect();
    assert_eq!(
        lines,
        [
            "- Prices are in cents.",
            "- Keep the old names. Now add a total."
        ]
    );
}

#[test]
fn long_messages_are_cut_so_short_ones_stay_whole() {
    let long = format!("Start {} end", "é".repeat(20_000));
    let note = session(&[said(&long), said("Use tabs.")])
        .messages_note(MESSAGES_BUDGET)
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
    let note = session(&rows).messages_note(MESSAGES_BUDGET).unwrap();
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
    .job_note(ROOM)
    .unwrap();
    assert!(
        note.contains("- a.py:\n  -     x = 1\n  +     x = 2\n"),
        "{note}"
    );
    assert!(!note.contains("b.py"), "a failed edit is not in the file");
    assert!(note.contains("`cd w && python3 -m pytest -q`\nIts output ended with:\n  1 failed"));
    assert!(note.ends_with("Already read: a.py (5-14)"), "{note}");
}

#[test]
fn a_record_logged_twice_counts_once() {
    let edit = |id: &str| {
        let input = json!({"file_path": "a.py", "old_string": "x = 1", "new_string": "x = 2"});
        [used(id, "Edit", input), answered(id, "ok", false)]
    };
    let ask = "Set x to two in the module, and leave every other name in it as it is.";
    let mut rows = vec![said(ask)];
    rows.extend(edit("1"));
    let once = session(&rows).job_note(ROOM);
    // The copy of a request, with work of a sub-agent in it.
    for mut copy in edit("1").into_iter().chain(edit("2")) {
        copy["type"] = json!("api-request-blob");
        rows.push(copy);
    }
    assert_eq!(session(&rows).job_note(ROOM), once);
    // Records kept by a summary, without and with the message before them.
    rows.extend(edit("1"));
    assert_eq!(session(&rows).job_note(ROOM), once);
    rows.push(said(ask));
    rows.extend(edit("1"));
    assert_eq!(session(&rows).job_note(ROOM), once);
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
    let note = session(&rows).job_note(ROOM).unwrap();
    assert!(note.contains("- a.py: written whole, 2 lines"), "{note}");
    let mut next = rows.to_vec();
    next.push(said("yes, carry on"));
    assert_eq!(session(&next).job_note(ROOM).unwrap(), note);
    next.push(said(
        "Now something else: give the settings page a dark theme and a switch for it.",
    ));
    assert_eq!(session(&next).job_note(ROOM), None);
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
    .job_note(ROOM)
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
    assert_eq!(session.messages_note(MESSAGES_BUDGET), None);
    assert_eq!(session.job_note(ROOM), None);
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
        "FAST=1 timeout -k 5 60s python3 -m pytest -q 2>&1 | tail -5",
        "cd w &&\\\n uv run pytest",
        "cargo +nightly test",
        "pnpm exec vitest run",
        "if python -m unittest; then echo ok; fi",
    ] {
        assert!(runs_tests(command), "{command}");
    }
    for command in [
        "ls tests",
        "cargo build",
        "python3 main.py",
        "git status",
        "npm run build",
        "rg pytest docs",
        "echo cargo test",
        "grep -rE 'jest|pytest -q' .",
        "git commit -m \"run; pytest\"",
        "pip install pytest",
    ] {
        assert!(!runs_tests(command), "{command}");
    }
}

#[test]
fn the_layout_of_lists_and_code_stays() {
    let note = session(&[
        said("Use this:\n\n```py\nif x:\n    return 1\n\nx = 2  \n```\n\n- one\n- two"),
        said("Then this:\n```py\nif x:\n    return 1\n```"),
    ])
    .messages_note(MESSAGES_BUDGET)
    .unwrap();
    assert!(
        note.ends_with(
            "- Use this:\n  ```py\n  if x:\n      return 1\n  \n  x = 2  \n  ```\n  - one\n  - two\n\
             - Then this:\n  ```py\n  if x:\n      return 1\n  ```"
        ),
        "{note}"
    );
}

#[test]
fn a_changed_mind_ends_on_the_last_word() {
    let note = session(&[said("Use tabs."), said("Use spaces."), said("Use tabs.")])
        .messages_note(MESSAGES_BUDGET)
        .unwrap();
    assert!(note.ends_with("\n- Use spaces.\n- Use tabs."), "{note}");
}

#[test]
fn code_does_not_repeat_what_was_said() {
    let note = session(&[
        said("Do not deploy."),
        said("Search for this text:\n```\nDo not deploy.\n```"),
    ])
    .messages_note(MESSAGES_BUDGET)
    .unwrap();
    assert!(note.contains("\n- Do not deploy.\n- Search for"), "{note}");
}

#[test]
fn a_block_ends_only_at_its_own_mark() {
    for block in [
        "````md\n```py\na  b\n\n```\nc  d\n````",
        "~~~\na  b\n\n```\nc  d\n~~~",
        "```\na  b\n\n``` no end\nc  d\n```",
    ] {
        let note = session(&[said(&format!("Use this:\n{block}\ne  f"))])
            .messages_note(MESSAGES_BUDGET)
            .unwrap();
        let kept = format!("- Use this:\n  {}\n  e f", block.replace('\n', "\n  "));
        assert!(note.ends_with(&kept), "{note}");
    }
}

#[test]
fn only_text_the_user_did_not_type_is_left_out() {
    let blocks = json!({"type": "user", "message": {"content": [
        {"type": "text", "text": "<ide_opened_file>a.py</ide_opened_file>"},
        {"type": "text", "text": "Explain this file."}]}});
    let session = session(&[
        said("<div> should become <section> everywhere."),
        said("<task-notification>done</task-notification>"),
        said("[Request interrupted by user]"),
        blocks,
    ]);
    assert_eq!(
        session.messages,
        [
            "<div> should become <section> everywhere.",
            "Explain this file."
        ]
    );
}

#[test]
fn a_small_budget_keeps_the_newest_messages() {
    let rows: Vec<Value> = (0..40)
        .map(|n| said(&format!("Rule {n} {}", "\u{1f600}".repeat(200))))
        .collect();
    let session = session(&rows);
    let note = session.messages_note(1_000).unwrap();
    assert!(note.contains("- Rule 39 "), "{note}");
    assert!(units(&note) <= 1_000);
    assert_eq!(session.messages_note(100), None);
    // Never the heading alone.
    for budget in 0..400 {
        let note = session.messages_note(budget);
        assert!(
            note.is_none_or(|note| note.contains("\n- Rule 39")),
            "{budget}"
        );
    }
}

#[test]
fn options_of_wrappers_and_listings_are_told_apart() {
    for command in [
        "env -C sub pytest -q",
        "uv run --project sub pytest -q",
        "timeout -k 5 60 uv run -p 3.12 pytest",
        "time -p pytest",
        "cargo nextest run",
        "cargo +nightly nextest r --lib",
        "cat > a.py <<'EOF'\nx = 1\nEOF\npytest -q",
        "cat <<-END | tee a\n\tx\n\tEND\ncargo test",
        "echo $((1 << 2))\npytest -q",
        "echo $((1 << 2))\ncargo test\n2",
        "(( x = (1 << 2) )); cat <<EOF\nx\nEOF\ncargo test",
        "cat <<< text\npytest -q",
    ] {
        assert!(runs_tests(command), "{command}");
    }
    for command in [
        "cargo nextest list",
        "cargo nextest run --no-run",
        "cargo test --no-run",
        "cargo test -- --list",
        "pytest --collect-only -q",
        "python3 -m pytest --co",
        "go test -c ./x",
        "npx vitest list",
        "cat <<'EOF'\npytest -q\nEOF",
        "cat > notes.md <<\"END\"\ncargo test\nEND\ngit status",
        "uv run --with pytest python app.py",
        "env -C",
    ] {
        assert!(!runs_tests(command), "{command}");
    }
}

#[test]
fn documents_without_an_end_are_read_once() {
    let started = std::time::Instant::now();
    let command = "cat <<A <<B\n".repeat(100_000);
    assert!(!runs_tests(&command));
    assert!(runs_tests(&format!("{command}pytest -q")));
    // Reading the rest again for each of them takes many minutes.
    assert!(started.elapsed().as_secs() < 30);
}

#[test]
fn reads_alone_are_worth_a_note() {
    let note = session(&[
        said("Why is the total wrong?"),
        used("1", "Read", json!({"file_path": "a.py"})),
        answered("1", "text", false),
    ])
    .job_note(ROOM)
    .unwrap();
    assert!(note.ends_with("\nAlready read: a.py (whole)"), "{note}");
    assert!(!note.contains("edits"), "{note}");
}

#[test]
fn an_edit_that_does_not_fit_leaves_room_for_shorter_ones() {
    let mut rows = vec![said("Change them all.")];
    let long = "p".repeat(2_900);
    for (id, path) in [("1", "short.py"), ("2", long.as_str()), ("3", "last.py")] {
        rows.push(used(
            id,
            "Edit",
            json!({"file_path": path, "old_string": "a", "new_string": "b".repeat(500)}),
        ));
        rows.push(answered(id, "ok", false));
    }
    let note = session(&rows).job_note(ROOM).unwrap();
    assert!(note.contains("- short.py:"), "{note}");
    assert!(note.contains("- last.py:"), "{note}");
}

#[test]
fn edits_without_room_leave_no_heading() {
    let edit = json!({"file_path": "/w/a.py", "old_string": "x", "new_string": "y"});
    let rows = [
        said("Fix it."),
        used("t1", "Edit", edit),
        answered("t1", "ok", false),
    ];
    let session = session(&rows);
    assert!(session.job_note(ROOM).unwrap().contains("These edits"));
    assert_eq!(session.job_note(100), None);
}

#[test]
fn the_size_of_the_messages_is_the_budget_that_cuts_nothing() {
    let code = format!("Keep this:\n```\nstart{}end\n```", " ".repeat(3_000));
    let rows = [said(&code), said("Ship it on Friday.")];
    let session = session(&rows);
    let size = session.messages_size();
    assert!(!session.messages_note(size).unwrap().contains('…'));
    assert!(session.messages_note(size - 1).unwrap().contains('…'));
}

#[test]
fn a_single_short_message_has_room_too() {
    let rows = [said("Fix it.")];
    let session = session(&rows);
    let note = session.messages_note(session.messages_size()).unwrap();
    assert!(note.ends_with("- Fix it."), "{note}");
}
