#![cfg(windows)]
//! Git Bash reads `$'…'` the way every POSIX shell does: single-quoted text
//! with its escapes written out. On Windows the command reader keeps an
//! unquoted backslash literal, so a path such as `src\main.rs` reads as
//! written, and it refused every `$'…'` word for that reason, even in a
//! command with no backslash at all. `x=$'a'; echo "$x"` was then blocked
//! outright with no approval to give it, while macOS and Linux allowed it.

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
        "guard-windows-ansi-c-{label}-{}",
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
    std::fs::create_dir_all(repository.join("app/items/[slug]")).unwrap();
    std::fs::write(
        repository.join("app/items/[slug]/page.tsx"),
        "export default function Page() { return null; }\n",
    )
    .unwrap();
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
fn an_ansi_c_word_reads_as_the_text_it_spells() {
    let fixture = fixture("words");
    let refused: Vec<String> = [
        "x=$'a'; echo \"$x\"",
        "echo $'a'",
        "printf '%s\\n' $'a\\tb'",
        "grep -n $'\\t' src/a.ts",
        "sort -t $'\\t' -k2 src/a.ts",
        "[ \"$(uname)\" = $'Darwin' ] && echo mac || echo other",
    ]
    .iter()
    .map(|command| (command, decide(&fixture, command)))
    .filter(|(_, result)| result.decision != "allow")
    .map(|(command, result)| format!("{command}: {} {}", result.reason_code, result.reason))
    .collect();
    assert!(refused.is_empty(), "{refused:#?}");
}

/// After a backslash the reader keeps literal, Git Bash can read the quotes
/// differently: `\$'x\'` is a literal `$` and a plain single-quoted word, so
/// the separator after it runs the next command.
#[test]
fn a_word_after_a_backslash_kept_literal_keeps_its_refusal() {
    let fixture = fixture("escaped");
    for command in [
        "echo \\$'x\\' ; rm -rf ~/notes ; $''",
        "type src\\a.ts; echo $'x\\' ; rm -rf ~/notes ; '",
    ] {
        let result = decide(&fixture, command);
        assert_ne!(
            result.decision, "allow",
            "{command}: {}",
            result.reason_code
        );
    }
}

/// Git Bash reads `\'` as a quote character, so the separators after it run
/// the commands between them. The reader opened a quote there and allowed the
/// whole line as one `echo`.
#[test]
fn an_escaped_quote_leaves_the_commands_after_it_reviewed() {
    let fixture = fixture("quote");
    for command in [
        "echo \\' ; rm -rf ~/notes ; echo \\'",
        "echo \\'; rm -rf ~/notes; echo \\'",
        "echo don\\'t ; rm -rf ~/notes ; echo \\'",
        "echo \\\" ; rm -rf ~/notes ; echo \\\"",
        "echo \\' && rm -rf ~/notes && echo \\'",
    ] {
        let result = decide(&fixture, command);
        assert_ne!(
            result.decision, "allow",
            "{command}: {}",
            result.reason_code
        );
    }
    let result = decide(&fixture, "echo don\\'t");
    assert_eq!(result.decision, "allow", "{}", result.reason_code);
}

/// `$'rm'` is the program `rm`, so every check that compares program names
/// treats the spelled-out word as the plain one. The destructive-text floor
/// reads the command as written on every platform, so the reason it names
/// can differ; the decision does not.
#[test]
fn a_spelled_out_program_name_gets_the_plain_names_decision() {
    let fixture = fixture("removal");
    for (spelled, plain) in [
        ("$'rm' -rf ~/notes", "rm -rf ~/notes"),
        ("$'\\x72m' -rf ~/notes", "rm -rf ~/notes"),
        ("$'rm' -rf /", "rm -rf /"),
        ("sh -c $'rm -rf ~/notes'", "sh -c 'rm -rf ~/notes'"),
    ] {
        let spelled_result = decide(&fixture, spelled);
        let plain_result = decide(&fixture, plain);
        assert_ne!(spelled_result.decision, "allow", "{spelled}");
        assert_eq!(
            spelled_result.decision, plain_result.decision,
            "{spelled}: {} vs {}",
            spelled_result.reason_code, plain_result.reason_code
        );
    }
}

/// Git Bash reads `\[slug\]` as a route folder and `\( … \)` as `find`'s
/// grouping, and agents write both that way. Read with the backslash kept
/// literal, the first became a glob and the second a subshell, and Windows
/// held them for review while macOS and Linux allowed them.
#[test]
fn an_escaped_route_folder_or_find_group_reads_as_git_bash_reads_it() {
    let fixture = fixture("route");
    let refused: Vec<String> = [
        "ls -la app/items/\\[slug\\]",
        "cat app/items/\\[slug\\]/page.tsx",
        "find src \\( -name '*.ts' -o -name '*.tsx' \\) -print",
        "find . \\( -name node_modules -o -name .git \\) -prune -o -type f -name '*.tsx' -print",
    ]
    .iter()
    .map(|command| (command, decide(&fixture, command)))
    .filter(|(_, result)| result.decision != "allow")
    .map(|(command, result)| format!("{command}: {} {}", result.reason_code, result.reason))
    .collect();
    assert!(refused.is_empty(), "{refused:#?}");
}

/// PowerShell runs a group whose first word names a program, and a real
/// separator still ends the command, so these keep their review.
#[test]
fn an_escaped_group_that_could_run_a_command_keeps_its_review() {
    let fixture = fixture("group");
    for command in [
        "find . \\( Remove-Item -Recurse -Force ~/notes \\)",
        "find . \\( -name x ; rm -rf ~/notes \\)",
        "ls app/items/\\[slug\\] ; rm -rf ~/notes",
    ] {
        let result = decide(&fixture, command);
        assert_ne!(
            result.decision, "allow",
            "{command}: {}",
            result.reason_code
        );
    }
}
