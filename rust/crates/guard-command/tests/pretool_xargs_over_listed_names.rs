#![cfg(unix)]
//! `git ls-files 'src/*.ts' | xargs wc -l`: names Git or `ls` printed, handed
//! to a reader, with or without line filters between them.
use crate::git_helper_fixture as fixture;
use crate::pretool_git_session_ops::default_controls;
use fixture::{evaluate_pre_tool_envelope_with_context, FixtureCleanup};
use serde_json::json;
use std::path::{Path, PathBuf};

fn layout(name: &str) -> (PathBuf, FixtureCleanup) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/pretool-xargs-over-listed-names")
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
    std::fs::create_dir_all(root.join("home/.ssh")).unwrap();
    std::fs::write(root.join("home/.ssh/id_ed25519"), "fixture\n").unwrap();
    assert!(std::process::Command::new("git")
        .args(["init", "-q"])
        .current_dir(&session)
        .status()
        .unwrap()
        .success());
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
fn names_git_and_ls_print_reach_a_reader_without_a_review() {
    // Names without NUL separators reach a reader only inside the workspace
    // sandbox, which a Linux host without a usable bubblewrap cannot start.
    if !guard_command::pretool::workspace_sandbox_available() {
        return;
    }
    let (home, _cleanup) = layout("allow");
    let mut asked = Vec::new();
    for harness in ["omp", "claude-code", "codex", "zcode"] {
        for command in [
            "git ls-files 'src/*.ts' | xargs wc -l",
            "git ls-files -z src | xargs -0 wc -l",
            "git ls-files src | xargs grep -n export",
            "git ls-files -z src | xargs -0 rg -n export",
            "git ls-files -z src | xargs -0 sed -n 1,5p",
            "git ls-files -z 'src/batch-*.ts' | xargs -0 sed -n 1,3p",
            "git ls-files | xargs wc -l | tail -1",
            "git ls-files '*.ts' | xargs wc -l | sort -rn | head -5",
            "git ls-files | grep '\\.ts$' | xargs wc -l",
            "git ls-files | grep -v test | head -20 | xargs grep -ln export",
            "git ls-files | grep -ve test | xargs wc -l",
            "git ls-files | grep '^src/.*ts$' | xargs wc -l",
            "git ls-files | grep -E \"(one|two)[.]ts$\" | xargs wc -l",
            "git --no-pager diff --name-only HEAD | xargs wc -l",
            "git diff --name-only --cached | sort -u | xargs ls -la",
            "ls docs/*.md | xargs wc -l",
            "cd docs && ls *.md | xargs wc -l",
            "ls src | xargs -n1 echo",
            "ls -t src | head -1 | xargs echo",
            "grep -rlZ export src | xargs -0 sed -n 1,5p",
            "grep -rl export src | grep -v two | sort | xargs wc -l",
            "find src -name '*.ts' | sort | xargs wc -l",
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
fn a_child_that_acts_or_a_stage_that_changes_the_names_still_asks() {
    let (home, _cleanup) = layout("keep");
    let mut passed = Vec::new();
    for harness in ["omp", "claude-code", "codex", "zcode"] {
        for command in [
            "git ls-files src | xargs rm",
            "git ls-files src | xargs sed -i s/a/b/",
            "git ls-files src | xargs sed -n 'w out.txt'",
            "git ls-files src | xargs sh",
            "git ls-files src | xargs -I{} sh -c 'cat {}'",
            // A bare name can begin with a dash, and `rg --pre` and `sed -i`
            // act.
            "git ls-files | xargs rg -n export",
            "git ls-files '*.ts' | xargs sed -n 1,5p",
            "git diff --name-only HEAD | xargs rg -n export",
            "ls src | xargs rg -n export",
            "git ls-files -z | xargs -0 rg -n export",
            "git ls-files -z 'src/../-*' | xargs -0 rg -n export",
            // A name holding a space, such as `src/a -i`, is split into an
            // option unless the names are NUL-separated.
            "git ls-files src | xargs rg -n export",
            "git ls-files -z src | xargs rg -n export",
            "git ls-files src | xargs sed -n 1,5p",
            "git ls-files src | grep one | xargs sed -n 1,5p",
            "grep -rl export src | xargs sed -n 1,5p",
            "find src -name '*.ts' | xargs sed -n 1,5p",
            "fd -t f -e ts . src | xargs sed -n 1,5p",
            // Not names alone.
            "git diff HEAD | xargs wc -l",
            "ls -l src | xargs wc -l",
            "git ls-files src | grep -o 'o.*' | xargs wc -l",
            "git ls-files src | awk '{print \"/etc/\" $1}' | xargs cat",
            "git ls-files src | sort -o out.txt | xargs wc -l",
            "git ls-files src | grep one ~/.ssh/id_ed25519 | xargs wc -l",
            // `-e` takes the rest of its cluster, so the last word is a file.
            "git ls-files src | grep -ev README.md | xargs wc -l",
            // A filter splits a name that holds a newline, so the second half
            // could open the next name with a dash.
            "git ls-files -z src | sort | xargs -0 sed -n 1,20p",
            "git ls-files -z src | tail -1 | xargs -0 sed -n 1,20p",
            "git ls-files -z src | grep -v x | xargs --null rg -n export",
            "git ls-files src | grep -ee README.md | xargs cat",
            "ls src | grep -iev README.md | xargs cat",
            // The shell can turn one unquoted word into a pattern and files.
            "git ls-files src | grep R* | xargs cat",
            "git ls-files src | grep ''R*'' | xargs cat",
            "git ls-files src | grep ''$PATTERN'' | xargs cat",
            "git ls-files src | grep 'R*' R* | xargs cat",
            "git ls-files src | grep R*'x' | xargs cat",
            "git ls-files src | grep {one,README.md} | xargs cat",
            "git ls-files src | grep $PATTERN | xargs cat",
            "git ls-files src | grep \"$PATTERN\" | xargs cat",
            "ls ~/.ssh | xargs cat",
            "cd ~/.ssh && ls | xargs cat",
            "git ls-files src | xargs cat ~/.ssh/id_ed25519",
        ] {
            let (action, reason) = decide(&home, harness, command);
            if matches!(action.as_str(), "allow" | "sandbox-required") {
                passed.push(format!("{harness}: {command}: {action} {reason}"));
            }
        }
    }
    assert!(passed.is_empty(), "{}", passed.join("\n"));
}
