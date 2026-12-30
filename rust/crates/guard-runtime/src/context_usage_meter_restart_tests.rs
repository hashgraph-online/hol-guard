use std::fs::{create_dir_all, File};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

use serde_json::json;

use super::{largest_before, largest_claude_restart, largest_restart, sizes, Sizes, CHATS, TAIL};

fn later() -> Instant {
    Instant::now() + Duration::from_secs(60)
}

fn request(size: u64) -> String {
    json!({"type": "token_usage_record", "payload": {"usage": {
        "input_tokens": size, "cached_input_tokens": size / 2, "output_tokens": 9}}})
    .to_string()
}

fn summary() -> String {
    json!({"type": "compacted", "payload": {"message": ""}}).to_string()
}

fn text(words: &str) -> String {
    json!({"type": "response_item", "payload": {"text": words}}).to_string()
}

fn chat(codex: &Path, name: &str, days_old: u64, lines: &[String]) -> PathBuf {
    let folder = codex.join("sessions/2026/12/01");
    create_dir_all(&folder).unwrap();
    let path = folder.join(format!("rollout-{name}.jsonl"));
    let mut file = File::create(&path).unwrap();
    writeln!(file, "{}", lines.join("\n")).unwrap();
    file.set_modified(SystemTime::now() - Duration::from_secs(days_old * 86_400))
        .unwrap();
    path
}

#[test]
fn the_largest_size_after_a_summary_counts_not_the_size_before_it() {
    let home = tempfile::tempdir().unwrap();
    let codex = home.path().join(".codex");
    let lines = [
        request(20_000),
        request(240_000),
        summary(),
        request(31_000),
        request(90_000),
    ];
    chat(&codex, "a", 0, &lines);
    let lines = [
        request(24_000),
        summary(),
        request(84_000),
        summary(),
        request(81_000),
    ];
    chat(&codex, "b", 2, &lines);
    assert_eq!(largest_restart(home.path(), None), Some(84_000));
}

#[test]
fn chats_without_a_summary_only_count_when_no_chat_has_one() {
    let home = tempfile::tempdir().unwrap();
    let codex = home.path().join(".codex");
    chat(&codex, "a", 0, &[request(17_000), request(50_000)]);
    chat(&codex, "b", 1, &[request(95_000), request(99_000)]);
    assert_eq!(largest_restart(home.path(), None), Some(95_000));
    chat(
        &codex,
        "c",
        1,
        &[request(20_000), summary(), request(30_000)],
    );
    assert_eq!(largest_restart(home.path(), None), Some(30_000));
}

#[test]
fn old_chats_other_files_and_a_missing_folder_say_nothing() {
    let home = tempfile::tempdir().unwrap();
    let codex = home.path().join(".codex");
    assert_eq!(largest_restart(home.path(), None), None);
    let path = chat(&codex, "old", 31, &[summary(), request(84_000)]);
    std::fs::copy(&path, path.with_file_name("notes.jsonl")).unwrap();
    assert_eq!(largest_restart(home.path(), None), None);
}

#[test]
fn only_the_newest_chats_are_read() {
    let home = tempfile::tempdir().unwrap();
    let codex = home.path().join(".codex");
    chat(&codex, "older", 9, &[summary(), request(84_000)]);
    for index in 0..CHATS {
        chat(
            &codex,
            &format!("n{index}"),
            1,
            &[summary(), request(30_000)],
        );
    }
    assert_eq!(largest_restart(home.path(), None), Some(30_000));
}

#[test]
fn another_codex_home_is_read_instead_of_the_usual_one() {
    let home = tempfile::tempdir().unwrap();
    let other = tempfile::tempdir().unwrap();
    chat(
        &home.path().join(".codex"),
        "a",
        0,
        &[summary(), request(84_000)],
    );
    chat(other.path(), "b", 0, &[summary(), request(33_000)]);
    let named = other.path().to_str().unwrap();
    assert_eq!(largest_restart(home.path(), Some(named)), Some(33_000));
    assert_eq!(largest_restart(home.path(), Some("  ")), Some(84_000));
}

#[test]
fn a_long_chat_is_read_from_near_its_end() {
    let home = tempfile::tempdir().unwrap();
    let lines = [
        request(24_000),
        summary(),
        request(84_000),
        text(&"x".repeat(5_000)),
        summary(),
        request(31_000),
    ];
    let path = chat(home.path(), "long", 0, &lines);
    let whole = Sizes {
        after_summary: Some(84_000),
        first: Some(24_000),
    };
    assert_eq!(sizes(&path, TAIL, later()), whole);
    let end = Sizes {
        after_summary: Some(31_000),
        first: None,
    };
    assert_eq!(sizes(&path, 4_000, later()), end);
}

#[test]
fn a_long_chat_without_a_summary_near_its_end_shows_how_it_started() {
    let home = tempfile::tempdir().unwrap();
    let filler = text(&"x".repeat(5_000));
    let lines = [text("hello"), request(84_000), filler, request(120_000)];
    let path = chat(home.path(), "one", 0, &lines);
    let start = Sizes {
        after_summary: None,
        first: Some(84_000),
    };
    assert_eq!(sizes(&path, 4_000, later()), start);
    // One taken up again after a summary did not start with that request.
    let filler = text(&"x".repeat(5_000));
    let lines = [summary(), request(31_000), filler, request(120_000)];
    let path = chat(home.path(), "two", 0, &lines);
    assert_eq!(sizes(&path, 4_000, later()), Sizes::default());
}

#[test]
fn nothing_is_read_after_the_deadline() {
    let home = tempfile::tempdir().unwrap();
    let codex = home.path().join(".codex");
    let path = chat(&codex, "a", 0, &[summary(), request(84_000)]);
    let over = Instant::now();
    assert_eq!(sizes(&path, TAIL, over), Sizes::default());
    assert_eq!(sizes(&path, 10, over), Sizes::default());
    assert_eq!(largest_before(home.path(), None, over), None);
    assert_eq!(largest_before(home.path(), None, later()), Some(84_000));
}

#[test]
fn quoted_records_and_requests_without_a_size_are_not_counted() {
    let home = tempfile::tempdir().unwrap();
    let quoted = text(&format!("{}\n{}", summary(), request(99_000)));
    let lines = [
        request(20_000),
        quoted,
        request(0),
        summary(),
        request(0),
        request(32_000),
    ];
    let path = chat(home.path(), "quoted", 0, &lines);
    let expected = Sizes {
        after_summary: Some(32_000),
        first: Some(20_000),
    };
    assert_eq!(sizes(&path, TAIL, later()), expected);
}

#[test]
fn claude_code_sessions_count_their_whole_input_and_not_their_sub_agents() {
    let home = tempfile::tempdir().unwrap();
    let project = home.path().join(".claude/projects/app");
    create_dir_all(&project).unwrap();
    let answer = |cached: u64, sidechain: bool| {
        json!({"type": "assistant", "isSidechain": sidechain, "message": {"usage": {
            "input_tokens": 4, "cache_creation_input_tokens": 1_000,
            "cache_read_input_tokens": cached, "output_tokens": 9}}})
        .to_string()
    };
    let boundary = json!({"type": "system", "subtype": "compact_boundary"}).to_string();
    let lines = [
        answer(20_000, false),
        answer(150_000, false),
        boundary,
        answer(90_000, true),
        answer(33_000, false),
        answer(70_000, false),
    ];
    std::fs::write(project.join("a.jsonl"), lines.join("\n") + "\n").unwrap();
    assert_eq!(largest_claude_restart(home.path(), None), Some(34_004));
    assert_eq!(
        largest_claude_restart(home.path(), Some("/no/such/folder")),
        None
    );
}

#[test]
fn logs_of_sub_agents_do_not_crowd_out_a_session() {
    let home = tempfile::tempdir().unwrap();
    let project = home.path().join(".claude/projects/app");
    let helpers = project.join("a/subagents");
    create_dir_all(&helpers).unwrap();
    let answer = |size: u64| {
        json!({"type": "assistant", "message": {"usage": {"input_tokens": size}}}).to_string()
    };
    std::fs::write(project.join("a.jsonl"), answer(41_000) + "\n").unwrap();
    for index in 0..CHATS {
        let log = helpers.join(format!("agent-{index}.jsonl"));
        std::fs::write(log, answer(90_000) + "\n").unwrap();
    }
    assert_eq!(largest_claude_restart(home.path(), None), Some(41_000));
}
