//! A shell reader handed a pattern inside a user skill folder, such as
//! `grep -n draft ~/.agents/skills/release-notes/scripts/*.sh`. Each script
//! and document a pattern like that names was admitted when spelled out one
//! by one, while the pattern itself asked: the expansion proof required its
//! directory to pass the file-read rule, which a hidden home folder never
//! does, instead of the listing rule that already admits a skill folder.

use super::Fixture;
use serde_json::json;
use std::fs;

fn bash(fixture: &Fixture, command: &str) -> String {
    let (action, reason) = fixture.run("claude-code", "Bash", json!({ "command": command }));
    format!("{action} {reason}")
}

const READERS: [&str; 4] = ["grep -n draft", "cat", "wc -l", "head -5"];

#[test]
fn a_pattern_over_a_skill_folder_reads_like_its_files() {
    let fixture = Fixture::new("glob-read");
    let home = fixture.home.to_string_lossy().into_owned();
    for tree in [".agents/skills", ".claude/skills", ".codex/skills"] {
        for (folder, pattern) in [
            ("release-notes/scripts", "*.sh"),
            ("release-notes/scripts", "d*.sh"),
            ("release-notes", "*.md"),
            ("release-notes/references", "*.md"),
        ] {
            for reader in READERS {
                for root in ["~", home.as_str()] {
                    let command = format!("{reader} {root}/{tree}/{folder}/{pattern}");
                    let decision = bash(&fixture, &command);
                    assert!(decision.starts_with("allow"), "{command}: {decision}");
                }
            }
        }
    }
    // A pattern beside another plain read, as an agent checks two helpers.
    let command = format!(
        "grep -n draft {home}/Code/widgets/src/main.rs ~/.agents/skills/release-notes/scripts/*.sh"
    );
    let decision = bash(&fixture, &command);
    assert!(decision.starts_with("allow"), "{command}: {decision}");
}

#[test]
fn a_pattern_that_reaches_a_secret_in_a_skill_folder_still_asks() {
    for (plant, pattern) in [
        ("release-notes/scripts/credentials.sh", "scripts/*.sh"),
        ("release-notes/scripts/server.pem", "scripts/*"),
        ("release-notes/scripts/notes", "scripts/*"),
        ("release-notes/scripts/.env", "scripts/*"),
        ("release-notes/data.json", "*.json"),
        ("release-notes/archive.tar", "*.tar"),
    ] {
        let fixture = Fixture::new("glob-secret");
        let planted = fixture.home.join(".agents/skills").join(plant);
        fs::create_dir_all(planted.parent().unwrap()).unwrap();
        fs::write(&planted, "draft fixture-value-not-a-real-one\n").unwrap();
        for reader in READERS {
            let command = format!("{reader} ~/.agents/skills/release-notes/{pattern}");
            let decision = bash(&fixture, &command);
            assert!(
                !decision.starts_with("allow"),
                "{plant}: {command}: {decision}"
            );
        }
    }
}

#[test]
fn a_pattern_over_a_tool_home_outside_its_skill_tree_still_asks() {
    let fixture = Fixture::new("glob-home");
    fs::write(fixture.home.join(".codex/auth.json"), "{\"draft\": 1}\n").unwrap();
    fs::write(fixture.home.join(".codex/config.sh"), "draft=1\n").unwrap();
    fs::write(fixture.home.join(".claude/settings.sh"), "draft=1\n").unwrap();
    let logs = fixture.home.join(".agents/logs");
    fs::create_dir_all(&logs).unwrap();
    fs::write(logs.join("run.sh"), "draft=1\n").unwrap();
    for pattern in [
        "~/.codex/*.sh",
        "~/.codex/*",
        "~/.claude/*.sh",
        "~/.agents/logs/*.sh",
        "~/.agents/*",
    ] {
        for reader in READERS {
            let command = format!("{reader} {pattern}");
            let decision = bash(&fixture, &command);
            assert!(!decision.starts_with("allow"), "{command}: {decision}");
        }
    }
}

/// A skill folder that is a link into a key store is judged where it leads.
#[test]
fn a_pattern_over_a_skill_folder_linked_to_a_key_store_still_asks() {
    let fixture = Fixture::new("glob-link");
    let ssh = fixture.home.join(".ssh");
    fs::create_dir_all(&ssh).unwrap();
    fs::write(ssh.join("config.sh"), "draft=1\n").unwrap();
    std::os::unix::fs::symlink(&ssh, fixture.home.join(".agents/skills/keys")).unwrap();
    for pattern in ["~/.agents/skills/keys/*.sh", "~/.agents/skills/keys/*"] {
        for reader in READERS {
            let command = format!("{reader} {pattern}");
            let decision = bash(&fixture, &command);
            assert!(!decision.starts_with("allow"), "{command}: {decision}");
        }
    }
}
