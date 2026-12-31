#![cfg(unix)]
//! A search of named files after a `cd` into a tool's own folder in the user
//! home, as in `cd ~/.agents/skills/release-notes && grep -n Rules SKILL.md`.
//!
//! The same search with the full path already runs. Its parity with every
//! direct spelling is held by `no_command_answers_more_freely_behind_the_cd`.
use crate::pretool_cd_into_tool_folders::{action, asks, home};

const HARNESSES: [&str; 3] = ["claude-code", "codex", "omp"];

#[test]
fn a_search_of_named_files_in_an_entered_folder_runs() {
    let home = home("named-search");
    for harness in HARNESSES {
        for command in [
            "cd ~/.agents/skills/release-notes && grep -n Rules SKILL.md",
            "cd ~/.agents/skills/release-notes && grep Rules SKILL.md",
            "cd ~/.agents/skills/release-notes && grep -n Rules ./SKILL.md | head -3",
            "cd ~/.agents/skills/release-notes && grep -nE 'Rules|Steps' SKILL.md notes.md",
            "cd ~/.agents/skills/release-notes && grep -n -A3 -m 2 Rules SKILL.md",
            "cd ~/.agents/skills/release-notes && grep -nE '^R.*s|[S]teps{0,2}' SKILL.md",
            "cd ~/.agents/skills/release-notes && grep -n \"R.*s\" SKILL.md",
            "cd ~/.agents/skills/release-notes && grep -n -e Rules -- SKILL.md",
            "cd ~/.agents/skills/release-notes && ls && grep -c Rules SKILL.md && head -3 SKILL.md",
            "cd ~/.agents/skills/release-notes && rg -n Rules SKILL.md",
            "cd ~/.claude/skills/release-notes && grep -n Rules SKILL.md",
        ] {
            assert_eq!(
                action(&home, harness, command),
                "allow",
                "{harness}: {command}"
            );
        }
    }
}

#[test]
fn a_search_that_may_open_something_else_keeps_its_review() {
    let home = home("open-search");
    let skill = home.join(".agents/skills/release-notes");
    std::fs::create_dir_all(skill.join(".private")).unwrap();
    std::fs::write(skill.join(".private/notes.md"), "fixture\n").unwrap();
    std::os::unix::fs::symlink(home.join(".ssh/id_ed25519"), skill.join("linked.md")).unwrap();
    std::os::unix::fs::symlink(skill.join(".private"), skill.join("public")).unwrap();
    for harness in HARNESSES {
        for command in [
            "cd ~/.agents/skills/release-notes && grep -n x credentials.json",
            "cd ~/.agents/skills/release-notes && grep -n x .env",
            "cd ~/.agents/skills/release-notes && grep -n x linked.md",
            "cd ~/.agents/skills/release-notes && grep -n x public/notes.md",
            "cd ~/.agents/skills/release-notes && grep -n x .private/notes.md",
            "cd ~/.agents/skills/release-notes && grep -n x ../../../.ssh/id_ed25519",
            "cd ~/.agents/skills/release-notes && grep -n x SKILL.md ~/.ssh/id_ed25519",
            "cd ~/.agents/skills/release-notes && grep -f SKILL.md credentials.json",
            "cd ~/.agents/skills/release-notes && grep -rn x .",
            // The shell turns each of these patterns into file names first.
            "cd ~/.agents/skills/release-notes && grep -n l* SKILL.md",
            "cd ~/.agents/skills/release-notes && grep -n -e l* SKILL.md",
            "cd ~/.agents/skills/release-notes && grep -n linked.?? SKILL.md",
            "cd ~/.agents/skills/release-notes && grep -n [cl]* SKILL.md",
            "cd ~/.agents/skills/release-notes && grep -n {x,linked.md} SKILL.md",
            "cd ~/.agents/skills/release-notes && grep -n $NAMES SKILL.md",
            "cd ~/.agents/skills/release-notes && rg -n l* SKILL.md",
            "cd ~/.agents/skills/release-notes && rg -n x",
            "cd ~/.agents/skills/release-notes && rg --pre cat x SKILL.md",
            "cd ~/.codex && grep -n x auth.json",
            "cd ~/.codex && rg -n x auth.json",
            "cd ~/.codex/sessions && grep -n x data.jsonl",
            "cd ~/.claude/projects/p && grep -n x data.jsonl",
            "cd ~/.ssh && grep -n x id_ed25519",
            "cd ~/.aws && grep -n x credentials",
            "cd ~/.agents/skills/release-notes && grep -n x SKILL.md && rm notes.md",
            "cd ~/.agents/skills/release-notes && grep -n x SKILL.md > notes.md",
        ] {
            assert!(asks(&home, harness, command), "{harness}: {command}");
        }
    }
}

#[test]
fn a_log_in_a_tools_own_cache_is_read_and_its_state_is_not() {
    let home = home("tool-cache");
    let cache = home.join(".cache/release-check");
    std::fs::create_dir_all(&cache).unwrap();
    for file in [
        "run.log",
        "session.json",
        "token.txt",
        "skill.md",
        "check.sh",
        "check.py",
    ] {
        std::fs::write(cache.join(file), "fixture\n").unwrap();
    }
    std::os::unix::fs::symlink(home.join(".ssh/id_ed25519"), cache.join("linked.log")).unwrap();
    for harness in HARNESSES {
        for command in [
            "cat ~/.cache/release-check/run.log",
            "tail -20 ~/.cache/release-check/run.log",
            "grep -n fixture ~/.cache/release-check/run.log",
            "cd ~/.cache/release-check && tail -20 run.log",
            "cd ~/.cache/release-check && grep -n fixture run.log",
        ] {
            assert_eq!(
                action(&home, harness, command),
                "allow",
                "{harness}: {command}"
            );
        }
        for command in [
            "cat ~/.cache/release-check/session.json",
            "cat ~/.cache/release-check/token.txt",
            "cat ~/.cache/release-check/linked.log",
            "cd ~/.cache/release-check && cat session.json",
            "cd ~/.cache/release-check && grep -n x token.txt",
            "cat ~/.cache/release-check/skill.md",
            "bash ~/.cache/release-check/check.sh",
            "sh ~/.cache/release-check/check.sh",
            ". ~/.cache/release-check/check.sh",
            "~/.cache/release-check/check.sh",
            "python3 ~/.cache/release-check/check.py",
            "cd ~/.cache/release-check && bash check.sh",
            "cd ~/.cache/release-check && python3 check.py",
        ] {
            assert!(asks(&home, harness, command), "{harness}: {command}");
        }
    }
}
