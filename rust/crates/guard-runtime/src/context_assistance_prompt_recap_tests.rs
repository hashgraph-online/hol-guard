use super::*;
use serde_json::json;
use std::fmt::Write as _;
use std::path::PathBuf;

const ID: &str = "019b4c1e-7a30-7c52-9f0a-2f7f3c1d5e88";

/// A session record in Codex's shape, line by line.
#[derive(Default)]
struct Record(String);

impl Record {
    fn line(mut self, kind: &str, payload: Value) -> Self {
        // Codex writes `type` before `payload`.
        writeln!(
            self.0,
            r#"{{"timestamp":"2026-12-01T10:00:00Z","type":"{kind}","payload":{payload}}}"#
        )
        .unwrap();
        self
    }

    fn answer(self, text: &str) -> Self {
        self.line(
            "event_msg",
            json!({"type": "task_complete", "turn_id": "t", "last_agent_message": text}),
        )
    }

    fn summary(self) -> Self {
        self.line(
            "compacted",
            json!({"message": "", "replacement_history": [{"type": "message", "role": "user"}]}),
        )
    }

    fn message(self, role: &str, text: &str) -> Self {
        self.line(
            "response_item",
            json!({"type": "message", "role": role, "content": [{"type": "input_text", "text": text}]}),
        )
    }

    fn patch(self) -> Self {
        let input = "await tools.apply_patch('*** Begin Patch\n*** End Patch')";
        self.line(
            "response_item",
            json!({"type": "custom_tool_call", "name": "exec", "input": input}),
        )
    }

    fn save(&self, dir: &Path) -> PathBuf {
        let path = dir.join(format!("rollout-2026-12-01T10-00-00-{ID}.jsonl"));
        std::fs::write(&path, &self.0).unwrap();
        path
    }

    fn read(&self) -> Option<Lost> {
        let dir = tempfile::tempdir().unwrap();
        read(&self.save(dir.path()), ID)
    }

    fn answers(&self) -> Option<Vec<String>> {
        self.read().map(|lost| lost.answers)
    }

    fn turn(self) -> Self {
        self.line("event_msg", json!({"type": "task_started", "turn_id": "t"}))
    }
}

fn texts(answers: &[&str]) -> Option<Vec<String>> {
    Some(answers.iter().map(|answer| (*answer).to_owned()).collect())
}

#[test]
fn a_summary_gives_back_the_answers_from_before_it() {
    let record = Record::default()
        .answer("Wrote the report; Densmore was late most often, 13 times.")
        .message("user", "Now the letter")
        .answer("Renamed the column.")
        .summary();
    assert_eq!(
        record.answers(),
        texts(&[
            "Wrote the report; Densmore was late most often, 13 times.",
            "Renamed the column."
        ])
    );
}

/// The files say what an edit did, so only findings go back.
#[test]
fn an_answer_about_an_edit_stays_out() {
    let record = Record::default()
        .turn()
        .patch()
        .answer("Added tests in test_cart.py.")
        .turn()
        .message("assistant", "I would call tools.apply_patch here")
        .answer("Densmore was late most often.")
        .turn()
        .line(
            "response_item",
            json!({"type": "function_call", "name": "apply_patch", "arguments": "{}"}),
        )
        .answer("Updated cart.py.")
        .summary();
    assert_eq!(record.answers(), texts(&["Densmore was late most often."]));
}

/// The session's memory starts over once per summary, also when there is no
/// answer to hand back.
#[test]
fn the_first_prompt_after_a_summary_is_told_from_later_ones() {
    let first = |record: &Record| record.read().map(|lost| lost.first);
    let edits = Record::default().turn().patch().answer("Updated.");
    assert_eq!(first(&edits), None);
    let between = edits.summary();
    assert_eq!(first(&between), Some(true));
    assert_eq!(between.answers(), texts(&[]));
    let within = between.answer("Updated again.").turn();
    assert_eq!(first(&within), Some(true));
    let later = within.answer("Updated once more.").turn();
    assert_eq!(first(&later), Some(false));
}

/// The chat still holds what was answered after the summary.
#[test]
fn an_answer_from_after_the_summary_is_left_out() {
    let record = Record::default()
        .answer("First.")
        .summary()
        .answer("Second.");
    assert_eq!(record.answers(), texts(&["First."]));
    let again = Record(record.0).summary();
    assert_eq!(again.answers(), texts(&["First.", "Second."]));
}

#[test]
fn nothing_is_handed_back_without_a_summary() {
    let record = Record::default().answer("First.").answer("Second.");
    assert_eq!(record.answers(), None);
}

/// Guard's own line after the summary says the answers are in the chat; the
/// next summary drops that line again.
#[test]
fn answers_go_back_once_per_summary() {
    let note = note(&["First.".to_owned()], MAX_CHARS).unwrap();
    let record = Record::default().answer("First.").summary().message(
        "developer",
        &format!("HOL Guard CIGAR found code\n\n{note}"),
    );
    assert_eq!(record.answers(), None);
    let again = Record(record.0).answer("Second.").summary();
    assert_eq!(again.answers(), texts(&["First.", "Second."]));
}

/// Text in the chat that looks like one of the records changes nothing.
#[test]
fn quoted_records_are_not_records() {
    let quoted = r#"{"type":"compacted","payload":{}}"#;
    let record = Record::default()
        .answer("First.")
        .message("user", quoted)
        .message("assistant", quoted);
    assert_eq!(record.answers(), None);
    let user = Record::default()
        .answer("First.")
        .summary()
        .message("user", &format!("{HEADER} What does this mean?"));
    assert_eq!(user.answers(), texts(&["First."]));
}

#[test]
fn only_the_newest_answers_are_kept() {
    let many = (0..MAX_ANSWERS + 8).fold(Record::default(), |record, at| {
        record.answer(&format!("Answer {at}."))
    });
    let kept = many.summary().answer("Later.").answers().unwrap();
    assert_eq!(kept.len(), MAX_ANSWERS);
    assert_eq!(kept.first().unwrap(), "Answer 8.");
    assert_eq!(kept.last().unwrap(), "Answer 39.");
}

#[test]
fn only_this_sessions_own_record_is_read() {
    let dir = tempfile::tempdir().unwrap();
    let record = Record::default().answer("First.").summary();
    let path = record.save(dir.path());
    assert!(read(&path, ID).is_some());
    assert!(read(&path, "019b4c1e-0000-7c52-9f0a-2f7f3c1d5e88").is_none());
    assert!(read(&path, "").is_none());
    assert!(read(Path::new(path.file_name().unwrap()), ID).is_none());
    let around = dir.path().join("x/..").join(path.file_name().unwrap());
    std::fs::create_dir(dir.path().join("x")).unwrap();
    assert!(read(&around, ID).is_none());
    let other = dir.path().join(format!("notes-{ID}.jsonl"));
    std::fs::copy(&path, &other).unwrap();
    assert!(read(&other, ID).is_none());
    #[cfg(unix)]
    {
        let link = dir.path().join(format!("rollout-link-{ID}.jsonl"));
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert!(read(&link, ID).is_none());
    }
}

/// A record longer than the part that is read starts at a whole line.
#[test]
fn a_long_record_is_read_from_a_whole_line_near_its_end() {
    let filler = "x".repeat(1024 * 1024);
    let mut record = Record::default().answer("Too far back.");
    for _ in 0..33 {
        record = record.message("user", &filler);
    }
    assert_eq!(
        record.answer("Near.").summary().answers(),
        texts(&["Near."])
    );
}

#[test]
fn an_answer_becomes_one_line_without_link_targets() {
    assert_eq!(
        tidy("Fixed [cart.py](/work/shop/cart.py:12).\n\n- All tests pass\n"),
        "Fixed cart.py. - All tests pass"
    );
}

#[test]
fn long_answers_are_cut_and_short_ones_stay_whole() {
    let short = "Densmore was late most often, 13 times.".to_owned();
    let long = "é".repeat(5_000);
    let text = note(&[short.clone(), long.clone(), long], MAX_CHARS).unwrap();
    assert!(text.len() <= MAX_CHARS, "{}", text.len());
    assert!(text.len() > MAX_CHARS * 8 / 10, "{}", text.len());
    assert!(text.starts_with(HEADER), "{text}");
    assert!(text.contains(&format!("\n- {short}\n- é")), "{text}");
    assert!(text.ends_with(TAIL), "{text}");
    assert_eq!(text.matches("é…").count(), 2);
}

/// Codex cuts a hook's context that is too long, so the answers take only
/// what the code note left, and wait when that is next to nothing.
#[test]
fn the_answers_fit_beside_the_code_note() {
    let answers = vec!["word ".repeat(400).trim().to_owned(); 20];
    let with = |chars: usize| {
        let mut response = json!({"hookSpecificOutput": {"additionalContext": "n".repeat(chars)}});
        hand_back(&mut response, &answers);
        context_len(&response)
    };
    assert!(with(0) > 3_000 && with(0) <= MAX_CHARS);
    assert!(with(7_000) > 9_000 && with(7_000) <= MAX_CONTEXT + 2);
    assert_eq!(with(9_500), 9_500);
    let mut none = json!({"hookSpecificOutput": {}});
    hand_back(&mut none, &[]);
    assert_eq!(context_len(&none), 0);
}
