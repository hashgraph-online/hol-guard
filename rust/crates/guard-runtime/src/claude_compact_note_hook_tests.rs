use std::fs;
use std::path::{Path, PathBuf};

use serde_json::{json, Value};

use super::{added, pending, session, LONGEST_CONTEXT};
use crate::claude_compact_note::units;
use crate::claude_session_start::context_output;

const OWN: &str = "Guard is active.";
const ID: &str = "5f0c";

struct Homes {
    dir: tempfile::TempDir,
}

impl Homes {
    fn new(window: u64) -> Self {
        let homes = Self {
            dir: tempfile::tempdir().unwrap(),
        };
        let settings = json!({
            "autoCompactWindow": 100_000, "env": {"CLAUDE_AUTOCOMPACT_PCT_OVERRIDE": "60"},
        });
        fs::create_dir_all(homes.project()).unwrap();
        fs::write(homes.settings(), settings.to_string()).unwrap();
        let record = json!({"settings_path": homes.settings(), "window": window, "denied_tools": [], "created": []});
        fs::write(
            homes.dir.path().join("claude-lean-sessions.json"),
            record.to_string(),
        )
        .unwrap();
        homes
    }

    fn settings(&self) -> PathBuf {
        self.dir.path().join(".claude/settings.json")
    }

    fn project(&self) -> PathBuf {
        self.dir.path().join(".claude/projects/app")
    }

    fn config(&self) -> String {
        json!({"fallback_command": ["guard"], "home": "/home/dev", "runtime_build": "1",
            "home_dir": self.dir.path(), "daemon_hook_command": ["guard"], "bridge_config": {}})
        .to_string()
    }

    fn context(&self, source: &str, transcript: &Path) -> String {
        let event = json!({"hook_event_name": "SessionStart", "source": source, "session_id": ID,
            "transcript_path": transcript});
        let notes = pending(
            event.to_string().as_bytes(),
            Some(self.dir.path()),
            &self.config(),
        );
        let output = added(context_output("SessionStart", OWN), notes.as_ref());
        let answer: Value = serde_json::from_str(&output).unwrap();
        assert_eq!(
            answer["hookSpecificOutput"]["hookEventName"],
            "SessionStart"
        );
        answer["hookSpecificOutput"]["additionalContext"]
            .as_str()
            .unwrap()
            .to_owned()
    }

    fn transcript(&self, message: &str) -> PathBuf {
        let path = self.project().join(format!("{ID}.jsonl"));
        let row = json!({"type": "user", "message": {"role": "user", "content": message}});
        fs::write(&path, format!("{row}\n")).unwrap();
        path
    }
}

#[test]
fn a_summed_up_session_gets_its_messages_back() {
    let homes = Homes::new(100_000);
    let transcript = homes.transcript("Never change the parser module.");
    let context = homes.context("compact", &transcript);
    assert!(context.starts_with(OWN), "{context}");
    assert!(context.contains("Never change the parser module."));
}

#[test]
fn other_starts_and_unreadable_sessions_keep_the_hooks_own_answer() {
    let homes = Homes::new(100_000);
    let transcript = homes.transcript("Never change the parser module.");
    for source in ["startup", "resume", "clear"] {
        assert_eq!(homes.context(source, &transcript), OWN);
    }
    assert_eq!(homes.context("compact", Path::new("/no/such/file")), OWN);
    assert_eq!(homes.context("compact", homes.dir.path()), OWN);
}

#[test]
fn only_the_sessions_own_file_in_this_home_is_read() {
    let homes = Homes::new(100_000);
    let own = homes.transcript("Never change the parser module.");
    assert_ne!(homes.context("compact", &own), OWN);
    let name = own.file_name().unwrap();
    // Another session of this home, and files outside its projects.
    let other = homes.project().join("77aa.jsonl");
    let nested = homes.project().join("deeper").join(name);
    let outside = homes.dir.path().join(name);
    let second = Homes::new(100_000);
    let elsewhere = second.transcript("Another home.");
    fs::create_dir(nested.parent().unwrap()).unwrap();
    for file in [&other, &nested, &outside] {
        fs::copy(&own, file).unwrap();
    }
    for file in [&other, &nested, &outside, &elsewhere] {
        assert_eq!(homes.context("compact", file), OWN, "{}", file.display());
    }
    #[cfg(unix)]
    {
        fs::remove_file(&own).unwrap();
        std::os::unix::fs::symlink(&outside, &own).unwrap();
        assert_eq!(homes.context("compact", &own), OWN);
    }
}

#[test]
fn nothing_is_added_unless_the_users_switch_is_on() {
    // The settings hold a limit Guard did not write.
    let homes = Homes::new(120_000);
    let transcript = homes.transcript("Never change the parser module.");
    assert_eq!(homes.context("compact", &transcript), OWN);
    fs::remove_file(homes.dir.path().join("claude-lean-sessions.json")).unwrap();
    assert_eq!(homes.context("compact", &transcript), OWN);
}

#[test]
fn the_context_stays_within_what_claude_code_keeps() {
    let homes = Homes::new(100_000);
    let transcript = homes.transcript(&format!("First {}", "\u{1f600}".repeat(9_000)));
    let last = json!({"type": "user", "message": {"content": "Ship it on Friday."}});
    let mut text = fs::read_to_string(&transcript).unwrap();
    text.push_str(&last.to_string());
    fs::write(&transcript, text).unwrap();
    let event =
        json!({"source": "compact", "session_id": ID, "transcript_path": transcript}).to_string();
    let notes = pending(event.as_bytes(), Some(homes.dir.path()), &homes.config());
    // A long answer of the hook's own leaves little room.
    let own = "o".repeat(LONGEST_CONTEXT - 600);
    let output = added(context_output("SessionStart", &own), notes.as_ref());
    let answer: Value = serde_json::from_str(&output).unwrap();
    let context = answer["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .unwrap();
    assert!(units(context) <= LONGEST_CONTEXT);
    assert!(context.ends_with("- Ship it on Friday."));
}

#[test]
fn only_the_end_of_a_huge_session_is_read() {
    let homes = Homes::new(100_000);
    let transcript = homes.transcript("An old message.");
    let size = fs::metadata(&transcript).unwrap().len();
    let last = json!({"type": "user", "message": {"content": "A new message."}}).to_string();
    let mut text = fs::read_to_string(&transcript).unwrap();
    text.push_str(&last);
    fs::write(&transcript, text).unwrap();
    let note = |tail| {
        session(fs::File::open(&transcript).unwrap(), tail)
            .unwrap()
            .messages_note(1_000)
            .unwrap()
    };
    assert!(note(size * 9).contains("An old message."));
    let short = note(last.len() as u64 + 5);
    assert!(!short.contains("An old message."));
    assert!(short.ends_with("- A new message."));
}

/// A chat of `jobs` jobs, each with a rule in the middle of its message, and
/// a last one with `edits` edits.
fn long_chat(homes: &Homes, jobs: usize, edits: usize) -> PathBuf {
    let filler = |job: usize| format!("Background number {job} about the work at hand. ").repeat(9);
    let mut rows: Vec<Value> = (0..jobs)
        .map(|job| {
            let said = format!(
                "Job {job}. {}Rule {job} holds. {}",
                filler(job),
                filler(job + 500)
            );
            json!({"type": "user", "message": {"content": said}})
        })
        .collect();
    for edit in 0..edits {
        let id = format!("t{edit}");
        let new = format!("value_{edit} = {}", "1 + ".repeat(120));
        let input =
            json!({"file_path": format!("/w/file{edit}.py"), "old_string": "x", "new_string": new});
        let call = json!({"type": "tool_use", "id": id, "name": "Edit", "input": input});
        let result = json!({"type": "tool_result", "tool_use_id": id, "content": "ok"});
        rows.push(json!({"type": "assistant", "message": {"content": [call]}}));
        rows.push(json!({"type": "user", "message": {"content": [result]}}));
    }
    let path = homes.project().join(format!("{ID}.jsonl"));
    let lines: Vec<String> = rows.iter().map(Value::to_string).collect();
    fs::write(&path, lines.join("\n")).unwrap();
    path
}

fn messages_part(context: &str) -> usize {
    units(&context[context.find("The user's own earlier messages").unwrap()..])
}

#[test]
fn the_messages_use_the_room_the_job_leaves() {
    let homes = Homes::new(100_000);
    let context = homes.context("compact", &long_chat(&homes, 30, 0));
    assert!(
        messages_part(&context) > 9_000,
        "{}",
        messages_part(&context)
    );
    assert!(units(&context) <= LONGEST_CONTEXT);
    assert!(context.contains("- Job 0. ") && context.contains("- Job 29. "));
}

#[test]
fn the_edits_give_way_to_many_messages_only() {
    let homes = Homes::new(100_000);
    let shown = |context: &str| context.matches("  + value_").count();
    let few = homes.context("compact", &long_chat(&homes, 2, 8));
    let many = homes.context("compact", &long_chat(&homes, 30, 8));
    assert!(messages_part(&many) > 7_500, "{}", messages_part(&many));
    assert!(shown(&few) > shown(&many) && shown(&many) > 0);
    // The newest edit is the one still shown.
    assert!(many.contains("  + value_7"));
    for context in [few, many] {
        assert!(units(&context) <= LONGEST_CONTEXT);
    }
}
