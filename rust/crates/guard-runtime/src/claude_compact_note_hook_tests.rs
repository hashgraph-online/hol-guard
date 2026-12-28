use std::fs;
use std::path::{Path, PathBuf};

use serde_json::{json, Value};

use super::{added, pending, shortened, LONGEST_CONTEXT};
use crate::claude_session_start::context_output;

const OWN: &str = "Guard is active.";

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
        fs::create_dir(homes.dir.path().join(".claude")).unwrap();
        fs::write(homes.settings(), settings.to_string()).unwrap();
        let record =
            json!({"settings_path": homes.settings(), "window": window, "denied_tools": []});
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

    fn config(&self) -> String {
        json!({"fallback_command": ["guard"], "home": "/home/dev", "runtime_build": "1",
            "home_dir": self.dir.path(), "daemon_hook_command": ["guard"], "bridge_config": {}})
        .to_string()
    }

    fn context(&self, source: &str, transcript: &Path) -> String {
        let event = json!({"hook_event_name": "SessionStart", "source": source,
            "transcript_path": transcript});
        let notes = pending(
            event.to_string().as_bytes(),
            Some(self.dir.path()),
            &self.config(),
        );
        let output = added(context_output("SessionStart", OWN), notes.as_deref());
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
        let path = self.dir.path().join("session.jsonl");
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
    let long = "\u{1f600}".repeat(LONGEST_CONTEXT);
    assert_eq!(shortened(&long).encode_utf16().count(), LONGEST_CONTEXT);
    assert_eq!(shortened(OWN), OWN);
}
