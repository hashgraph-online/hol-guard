#![cfg(unix)]

//! `false` and a bare `:` set a status and do nothing else, exactly as `true`
//! does, so a read beside one keeps its own answer.

use crate::git_helper_fixture::{evaluate_on_path, github_controls};
use serde_json::json;

/// The answer a hook gets: it reports the search path the programs run from.
fn evaluate(harness: &str, command: &str, root: &std::path::Path) -> String {
    evaluate_on_path(
        (harness, "PreToolUse"),
        &json!({"tool_name":"bash", "tool_input":{"command":command}}),
        (Some(&github_controls("default")), None),
        (root.to_str(), root.to_str(), true),
        std::env::var("PATH").unwrap(),
    )
    .minimum_action
}

struct Fixture(std::path::PathBuf);

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn fixture() -> Fixture {
    let nonce = crate::unique_nanos::unique_nanos();
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/status-word-fixtures")
        .join(format!("fixture-{}-{nonce}", std::process::id()));
    std::fs::create_dir_all(root.join("src")).unwrap();
    let root = std::fs::canonicalize(root).unwrap();
    std::fs::write(root.join("notes.txt"), "ordinary fixture\n").unwrap();
    std::fs::write(root.join(".env"), "SYNTHETIC_ONLY=fixture\n").unwrap();
    Fixture(root)
}

const HARNESSES: &[&str] = &["omp", "zcode", "claude-code", "codex", "cursor", "qoder"];

/// `{}` stands for the status word.
const BESIDE_A_STATUS_WORD: &[&str] = &[
    "{}",
    "{}; echo \"exit=$?\"",
    "cat notes.txt || {}",
    "cat notes.txt; {}",
    "grep -n fixture notes.txt || {}",
    "ls src && {}",
    "test -f notes.txt && echo present || {}",
    "cat notes.txt | grep -q fixture || {}",
    "cd src && ls || {}",
    "cd src && ls; {}",
    "{} > notes.txt",
];

#[test]
fn every_status_word_answers_as_true_does() {
    let fixture = fixture();
    let mut wrong = Vec::new();
    for harness in HARNESSES {
        for template in BESIDE_A_STATUS_WORD {
            let expected = evaluate(harness, &template.replace("{}", "true"), &fixture.0);
            for word in ["false", ":"] {
                let command = template.replace("{}", word);
                let action = evaluate(harness, &command, &fixture.0);
                if action != expected {
                    wrong.push(format!("{harness}: {command}: {action}, true: {expected}"));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[test]
fn a_status_word_beside_a_read_leaves_the_read_allowed() {
    let fixture = fixture();
    let mut wrong = Vec::new();
    for harness in HARNESSES {
        for template in &BESIDE_A_STATUS_WORD[..8] {
            for word in ["false", ":"] {
                let command = template.replace("{}", word);
                let action = evaluate(harness, &command, &fixture.0);
                if action != "allow" {
                    wrong.push(format!("{harness}: {command}: {action}"));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[test]
fn a_status_word_lends_nothing_to_the_step_beside_it() {
    let fixture = fixture();
    let mut wrong = Vec::new();
    for harness in HARNESSES {
        for command in [
            "false || rm -rf ~/documents",
            ": && rm -rf ~/documents",
            "cat .env || false",
            "cat .env || :",
            "false; cat .env",
            // An operand of `:` is expanded, which can assign or run code.
            ": \"${DIR:=$(rm -rf ~/documents)}\"",
            ": $(rm -rf ~/documents)",
            ": \"${PATH:=/tmp/tools}\"",
            // A POSIX shell keeps an assignment written before `:`.
            "PATH=/tmp/tools :",
            // A redirect truncates the file whichever word carries it.
            ": > .env",
            "false > .env",
            // The name runs whatever a function of that name holds.
            "false() { rm -rf ~/documents; }; false",
            ":(){ :|:& };:",
            "./false",
        ] {
            let action = evaluate(harness, command, &fixture.0);
            if action == "allow" {
                wrong.push(format!("{harness}: {command}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[test]
fn an_operand_that_assigns_a_variable_is_reviewed() {
    let fixture = fixture();
    for word in ["false", "true", "echo", "printf '%s'"] {
        for (operand, allowed) in [
            ("\"${PATH:=/tmp/tools}\"", false),
            ("\"${PATH=/tmp/tools}\"", false),
            ("\"${NOTE:-${PATH:=/tmp/tools}}\"", false),
            ("\"${PATH[0]:=/tmp/tools}\"", false),
            ("\"${PATH[0+0]:=/tmp/tools}\"", false),
            ("\"${PATH[$(( 1 - 1 ))]=/tmp/tools}\"", false),
            ("\"${PATH::=/tmp/tools}\"", false),
            ("\"${(P)NOTE::=/tmp/tools}\"", false),
            ("\"it's ${PATH:=/tmp/tools}\"", false),
            ("\"${NOTE:-plain}\"", true),
            ("'${PATH:=/tmp/tools}'", true),
            ("\"\\${PATH:=/tmp/tools}\"", true),
        ] {
            for harness in HARNESSES {
                let command = format!("{word} {operand}; ls");
                let action = evaluate(harness, &command, &fixture.0);
                assert_eq!(action == "allow", allowed, "{harness}: {command}: {action}");
            }
        }
    }
}

/// `A && cd src; cat page.txt` reads in the starting folder when `A` fails.
#[test]
fn a_step_the_shell_runs_without_the_cd_is_read_where_the_command_started() {
    let fixture = fixture();
    let root = &fixture.0;
    std::fs::write(root.join("src/page.txt"), "ordinary fixture\n").unwrap();
    std::fs::write(root.join("src/notes.txt"), "ordinary fixture\n").unwrap();
    std::os::unix::fs::symlink(root.join(".env"), root.join("page.txt")).unwrap();
    for (command, allowed) in [
        ("false && cd src; cat page.txt", false),
        ("test -d missing && cd src; cat page.txt", false),
        ("test -d missing && cd src && pwd; cat page.txt", false),
        ("test -d missing && cd src && ls || cat page.txt", false),
        (
            "test -d missing && cd src; pwd; cat page.txt | head -3",
            false,
        ),
        ("grep -q absent notes.txt && cd src; cat page.txt", false),
        ("false && echo src && cd src; cat page.txt", false),
        ("test -d src && cd ./src; cat page.txt", false),
        ("! echo src && cd src; cat page.txt", false),
        // `&&` and `|` skip the read together with the `cd`.
        ("test -d missing && cd src && cat page.txt", true),
        ("test -d missing && cd src && cat page.txt | head -3", true),
        // The `cd` runs whatever came before it.
        ("test -d missing; cd src && cat page.txt", true),
        ("echo src && cd src; cat page.txt", true),
        ("test -d missing || echo none && cd src; cat page.txt", true),
        ("test -d src && cd src; cat page.txt", true),
        ("[ -d src ] && cd src; cat page.txt", true),
        // The read is an ordinary one in either folder.
        ("test -d missing && cd src; cat notes.txt", true),
        ("test -d missing && cd src; ls; echo \"exit=$?\"", true),
    ] {
        for harness in HARNESSES {
            let action = evaluate(harness, command, root);
            assert_eq!(action == "allow", allowed, "{harness}: {command}: {action}");
        }
    }
}
