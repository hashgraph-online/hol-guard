#![cfg(windows)]
//! Agents wait for a clock with a string comparison:
//! `until [ "$(date +%Y%m%d)" \> "20200101" ]; do sleep 5; done`. Git Bash
//! reads `\>` inside `[` and a lone `>` inside `[[` as the comparison word.
//! The Windows reader keeps an unquoted backslash literal, so it read each one
//! as a redirection into `20200101` and held the wait for review, while macOS
//! and Linux allowed it.

#[allow(dead_code)]
#[path = "support/git_helper_fixture.rs"]
mod git_helper_fixture;

use git_helper_fixture::{canonical_spelling, evaluate_pre_tool_envelope_with_context};
use serde_json::json;
use std::path::{Path, PathBuf};

struct Fixture {
    home: PathBuf,
    repository: PathBuf,
    root: PathBuf,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

/// A home with one committed project.
fn fixture(label: &str) -> Fixture {
    let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "guard-windows-clock-{label}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&root);
    let home = root.join("home");
    let repository = home.join("project");
    std::fs::create_dir_all(repository.join("src")).unwrap();
    std::fs::write(home.join(".gitconfig"), "").unwrap();
    let home = canonical_spelling(&home);
    let repository = canonical_spelling(&repository);
    git_helper_fixture::git(&home, &repository, &["init", "--quiet"]);
    git_helper_fixture::git(&home, &repository, &["config", "user.name", "Fixture"]);
    git_helper_fixture::git(
        &home,
        &repository,
        &["config", "user.email", "fixture@example.invalid"],
    );
    std::fs::write(repository.join("src/a.ts"), "export const a = 1;\n").unwrap();
    git_helper_fixture::git(&home, &repository, &["add", "-A"]);
    git_helper_fixture::git(&home, &repository, &["commit", "--quiet", "-m", "base"]);
    Fixture {
        home,
        repository,
        root,
    }
}

fn decide(fixture: &Fixture, command: &str) -> guard_contracts::PreToolResultV1 {
    let controls = git_helper_fixture::github_controls("default");
    evaluate_pre_tool_envelope_with_context(
        "omp",
        "PreToolUse",
        &json!({"tool_name":"bash", "tool_input":{"command":command}}),
        Some(&controls),
        None,
        fixture.home.to_str(),
        fixture.repository.to_str(),
    )
}

#[test]
fn a_clock_wait_reads_as_git_bash_reads_it() {
    let fixture = fixture("waits");
    let refused: Vec<String> = [
        r#"until [ "$(date +%Y%m%d)" \> "20200101" ]; do sleep 5; done; echo quiet-window-done"#,
        r#"while true; do t=$(date +%Y%m%d); if [ "$t" \> "20200101" ]; then echo done; break; fi; sleep 10; done"#,
        r#"while :; do t=$(date +%s); if [ "$t" -ge 1600000000 ]; then break; fi; sleep 5; done; echo ready"#,
        r#"while [[ "$(date +%Y%m%d)" < "20200101" ]]; do sleep 5; done; echo quiet-window-done"#,
        r#"while true; do t=$(date +%Y%m%d); if [[ "$t" > "20200101" ]]; then echo done; break; fi; sleep 10; done"#,
        r#"until [ "$(date +%H%M)" \< "0000" ]; do sleep 30; done; echo ok"#,
        r#"[ "$(date +%H)" \> "12" ] && echo late || echo early"#,
        r#"[[ "$(git --version)" < "git version 9" ]] && echo ok"#,
        r#"if [ "$(git --version)" \< "git version 9" ]; then echo ok; elif [ "$(date +%Y)" \> "2000" ]; then echo new; fi"#,
    ]
    .iter()
    .map(|command| (command, decide(&fixture, command)))
    .filter(|(_, result)| result.decision != "allow")
    .map(|(command, result)| format!("{command}: {} {}", result.reason_code, result.reason))
    .collect();
    assert!(refused.is_empty(), "{refused:#?}");
}

/// cmd reads `<` and `>` as redirections wherever they stand. Where its
/// command could be a real program, or the file it would empty has a name
/// that is not a number, the comparison keeps its review.
#[test]
fn a_comparison_cmd_could_run_keeps_its_review() {
    let fixture = fixture("redirects");
    for command in [
        r#"[ "$(date +%H)" \> "README.md" ]"#,
        r#"[[ "$(date +%H)" > "src/a.ts" ]]"#,
        r#"echo a \> 1"#,
        r#"cat src/a.ts; [ "$(date +%H)" \> 12 ]"#,
        r#"[ "a" \< "b" ] > /tmp/x"#,
        r#"[[ "a" < "b" ]] > /tmp/x"#,
        r#"until [[ "$(date +%H%M%S)" > "145135" ]]; do sleep 5; done; rm -rf ~/notes"#,
        r#"[[ "$(cat ~/.ssh/id_rsa)" < "b" ]]"#,
    ] {
        let result = decide(&fixture, command);
        assert_ne!(
            result.decision, "allow",
            "{command}: {}",
            result.reason_code
        );
    }
}
