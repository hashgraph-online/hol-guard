#![cfg(unix)]
//! `wc -l $(git ls-files src)`, `f=$(ls … | head -1); cat "$f"` and the loops
//! that read each name a listing prints.
use crate::git_helper_fixture as fixture;
use crate::pretool_git_session_ops::default_controls;
use fixture::{evaluate_pre_tool_envelope_with_context, FixtureCleanup};
use serde_json::json;
use std::path::{Path, PathBuf};

fn layout(name: &str) -> (PathBuf, FixtureCleanup) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/pretool-reads-of-listed-names")
        .join(format!("{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let cleanup = FixtureCleanup(root.clone());
    let session = root.join("home/work/session");
    for directory in ["src", "docs"] {
        std::fs::create_dir_all(session.join(directory)).unwrap();
    }
    for file in ["src/one.ts", "src/two.ts", "docs/guide.md"] {
        std::fs::write(session.join(file), "export const one = 1;\n").unwrap();
    }
    // A tracked name that `rg` would read as its `--pre` option.
    std::fs::write(session.join("--pre=true"), "x\n").unwrap();
    std::fs::create_dir_all(root.join("home/.ssh")).unwrap();
    std::fs::write(root.join("home/.ssh/id_ed25519"), "fixture\n").unwrap();
    let home = root.join("home");
    let identity = ["-c", "user.name=Fixture", "-c", "user.email=fixture"];
    fixture::git(&home, &session, &["init", "-q"]);
    fixture::git(&home, &session, &["add", "."]);
    let commit = ["-c", "commit.gpgsign=false", "commit", "-qm", "fixture"];
    fixture::git(&home, &session, &[&identity[..], &commit[..]].concat());
    // A tracked change, so `git diff --name-only HEAD` lists a file.
    std::fs::write(session.join("src/one.ts"), "export const one = 2;\n").unwrap();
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

const HARNESSES: [&str; 4] = ["omp", "claude-code", "codex", "zcode"];

#[test]
fn reads_of_listed_names_run_without_a_review() {
    let (home, _cleanup) = layout("allow");
    let mut asked = Vec::new();
    for harness in HARNESSES {
        for command in [
            "wc -l $(git ls-files src)",
            "wc -l $(git ls-files '*.ts') | tail -1",
            "cat $(ls -t docs/*.md | head -1)",
            "cat \"$(ls -t docs/*.md | head -1)\" | head -20",
            "grep -n export $(git ls-files src)",
            "wc -l $(find docs -name '*.md')",
            "f=$(ls -t docs/*.md | head -1); cat \"$f\"",
            "f=$(ls -t docs/*.md | head -1) && echo \"== $f\" && tail -5 \"$f\"",
            "for f in $(git ls-files src); do wc -l \"$f\"; done",
            "for f in $(git ls-files src); do echo \"== $f\"; head -5 \"$f\"; done",
            "for f in $(git diff --name-only HEAD); do [ -f \"$f\" ] && wc -l \"$f\"; done",
            "for f in $(git ls-files src); do echo \"$f: $(wc -l < \"$f\")\"; done",
            "git ls-files src | while read -r f; do wc -l \"$f\"; done",
            "git ls-files src | while IFS= read -r f; do wc -l \"$f\"; done | sort -rn | head -5",
            "find docs -name '*.md' | while read -r f; do echo \"$f: $(wc -l < \"$f\")\"; done",
            "cd docs && for f in $(ls *.md); do head -3 \"$f\"; done",
        ] {
            let (action, reason) = decide(&home, harness, command);
            if !matches!(action.as_str(), "allow" | "sandbox-required") {
                asked.push(format!("{harness}: {command}: {action} {reason}"));
            }
        }
    }
    assert!(asked.is_empty(), "{}", asked.join("\n"));
}

#[test]
fn acting_on_listed_names_or_reading_private_ones_still_asks() {
    let (home, _cleanup) = layout("keep");
    let mut passed = Vec::new();
    for harness in HARNESSES {
        for command in [
            "rm $(git ls-files src)",
            "for f in $(git ls-files src); do rm \"$f\"; done",
            "for f in $(git ls-files src); do sed -i s/a/b/ \"$f\"; done",
            "for f in $(git ls-files src); do sh \"$f\"; done",
            "f=$(ls src | head -1); sh \"$f\"",
            "git ls-files src | while read -r f; do rm -f \"$f\"; done",
            "cat $(ls ~/.ssh/id_ed25519)",
            "cat $(find ~/.ssh -type f)",
            "for f in $(ls ~/.ssh/*); do cat \"$f\"; done",
            "ls ~/.ssh/* | while read -r f; do cat \"$f\"; done",
            "for f in $(git ls-files src); do echo \"$f\"; cat ~/.ssh/id_ed25519; done",
            "for f in $(git ls-files src); do echo \"$(cat ~/.ssh/id_ed25519)\"; wc -l \"$f\"; done",
            "for f in $(git ls-files src); do wc -l \"$f\"; done | tee ~/.zshrc",
            // The tail takes what every step prints, file text included.
            "for f in $(git ls-files src); do cat \"$f\"; ls docs; done | xargs cat",
            "for f in $(git ls-files src); do cat \"$f\"; ls docs; done | sh",
            // A bare name can begin with a dash, and `rg --pre` acts.
            "rg -n export $(git ls-files)",
        ] {
            let (action, reason) = decide(&home, harness, command);
            if matches!(action.as_str(), "allow" | "sandbox-required") {
                passed.push(format!("{harness}: {command}: {action} {reason}"));
            }
        }
    }
    assert!(passed.is_empty(), "{}", passed.join("\n"));
}

#[test]
fn a_loop_that_only_shows_names_still_needs_the_listing_to_prove_itself() {
    let (home, _cleanup) = layout("monitor");
    let session = home.join("work/session");
    let command = "for f in $(git ls-files src); do echo \"$f\"; done";
    assert!(std::process::Command::new("git")
        .args([
            "config",
            "core.fsmonitor",
            "touch /tmp/fixture-marker; false"
        ])
        .current_dir(&session)
        .status()
        .unwrap()
        .success());
    for harness in HARNESSES {
        let (action, reason) = decide(&home, harness, command);
        assert_ne!(action, "allow", "{harness}: {reason}");
    }
}
