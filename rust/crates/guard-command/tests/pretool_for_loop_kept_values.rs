#![cfg(unix)]
//! A value a `for` loop keeps and hands on is decided like the steps written
//! out once per word, and a part of a kept value prints like the whole.
use guard_command::pretool::{evaluate_pre_tool_envelope_with_execution_context, PathContext};
use serde_json::json;
use std::path::{Path, PathBuf};

/// A home holding one project, removed when the guard drops. The root stays
/// below the target directory: `$TMPDIR` on macOS resolves under
/// `/private/var`, which the sensitive-root screen rejects.
fn home() -> (tempfile::TempDir, PathBuf) {
    let parent =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/pretool-for-loop-kept-values");
    std::fs::create_dir_all(&parent).unwrap();
    let root = tempfile::Builder::new()
        .prefix("home-")
        .tempdir_in(parent)
        .unwrap();
    let home = root.path().join("home");
    let project = home.join("project");
    std::fs::create_dir_all(project.join(".git")).unwrap();
    std::fs::create_dir_all(project.join("src")).unwrap();
    std::fs::write(project.join("README.md"), "# Fixture\n").unwrap();
    std::fs::write(project.join("src/a.md"), "a\n").unwrap();
    let home = std::fs::canonicalize(home).unwrap();
    (root, home)
}

fn action(home: &Path, command: &str) -> String {
    let environment = guard_contracts::GuardExecutionEnvironmentV1 {
        path: "/usr/bin:/bin".to_owned(),
        environment_digest: "0".repeat(64),
        home: Some(home.to_str().unwrap().to_owned()),
        ..Default::default()
    };
    let cwd = home.join("project");
    let result = evaluate_pre_tool_envelope_with_execution_context(
        "claude-code",
        "PreToolUse",
        &json!({"tool_name": "bash", "tool_input": {"command": command}}),
        None,
        None,
        PathContext {
            home_dir: home.to_str(),
            cwd: cwd.to_str(),
            ..PathContext::default()
        },
        Some(&environment),
    );
    format!("{} {}", result.minimum_action, result.reason_code)
}

#[test]
fn a_git_or_github_step_reads_the_value_its_pass_kept() {
    let (_root, home) = home();
    for command in [
        r#"for n in 9 8; do h=$(gh pr view $n --json headRefOid --jq .headRefOid); gh run list --commit "$h"; done"#,
        r#"for n in 9 8; do h=$(gh pr view $n --json headRefOid --jq .headRefOid); gh api "repos/example-org/app/commits/$h/check-runs?per_page=100" --jq .total_count; done"#,
        r#"for r in HEAD main; do h=$(git rev-parse $r); git log -1 --oneline $h; done"#,
        r#"for r in HEAD main; do h=$(git rev-parse $r); echo "$r ${h:0:9}"; done"#,
        r#"for r in HEAD main; do h=$(git rev-parse $r); echo "${h:-none}"; git show --stat "$h" | head -5; done"#,
    ] {
        let action = action(&home, command);
        assert!(action.starts_with("allow "), "{command}: {action}");
    }
}

#[test]
fn a_kept_value_that_steers_a_step_keeps_its_stop() {
    let (_root, home) = home();
    for command in [
        "for n in 1 2; do h=$(cat names.txt); $h; done",
        "for n in 1 2; do h=$(cat names.txt); bash -c \"$h\"; done",
        "for n in 1 2; do h=$(cat names.txt); node $h; done",
        "for n in 1 2; do h=$(cat names.txt); git -c core.pager=\"$h\" log -1; done",
        "for n in 1 2; do h=$(cat names.txt); git push origin $h; done",
        "for n in 1 2; do h=$(cat names.txt); git branch -D $h; done",
        "for n in 1 2; do h=$(cat names.txt); gh pr merge $h; done",
        "for n in 1 2; do h=$(cat names.txt); gh api -X DELETE repos/example-org/app/$h; done",
        "for n in 1 2; do h=$(cat names.txt); echo \"${h:-$(id > a.txt)}\"; done",
        "for n in 1 2; do h=$(cat names.txt); echo \"${h:x[$(id)]}\"; done",
        "for n in 1 2; do h=$(cat names.txt); echo \"${h:=a}\"; done",
        "for n in 1 2; do h=$(cat names.txt); echo \"${h:0:9}\" | sh; done",
        "for n in 1 2; do h=$(cat names.txt); ${h:0:9}; done",
        "for n in 1 2; do h=$(cat names.txt); git log -1 ${h#x} --output=a.txt; done",
        "for n in 1 2; do echo \"${n:0:1}\"; h=$(cat names.txt); $h; done",
    ] {
        let action = action(&home, command);
        assert!(!action.starts_with("allow "), "{command}: {action}");
    }
}

#[test]
fn a_loop_reads_what_an_earlier_step_kept() {
    let (_root, home) = home();
    for command in [
        r#"b=$(git rev-parse HEAD); for f in README.md src/a.md; do git log -1 --oneline $b -- $f; done"#,
        r#"b=$(git rev-parse HEAD); for f in README.md src/a.md; do echo "$b $f"; done; git status --short"#,
        r#"sha=$(gh pr view 9 --json headRefOid --jq .headRefOid); for p in 1 2; do gh api "repos/example-org/app/commits/$sha/check-runs?page=$p" --jq .total_count; done"#,
        "a=$(git rev-parse HEAD)\nb=\"$(git branch --show-current)\"\nfor f in README.md src/a.md; do echo \"$a $b $f\"; done",
        r#"b=$(git rev-parse HEAD); for r in main dev; do git log -1 $r; done; for f in README.md src/a.md; do echo "$b $f"; done"#,
        "for n in 1 2; do h=$(git rev-parse HEAD~$n); echo $h; done",
        r#"for n in 1 2; do echo "$n $(git log -1 --format=%h HEAD~$n)"; done"#,
    ] {
        let action = action(&home, command);
        assert!(action.starts_with("allow "), "{command}: {action}");
    }
}

#[test]
fn an_earlier_kept_value_that_steers_the_loop_keeps_its_stop() {
    let (_root, home) = home();
    for command in [
        "b=$(cat names.txt); for f in a b; do $b $f; done",
        "b=$(cat names.txt); for f in a b; do bash -c \"$b $f\"; done",
        "b=$(cat names.txt); for f in a b; do node $b $f; done",
        "b=$(cat names.txt); for f in a b; do rm -rf \"$b/$f\"; done",
        "b=$(cat names.txt); for f in a b; do git branch -D $b; echo $f; done",
        "b=$(cat names.txt); for f in a b; do git -c core.pager=\"$b\" log -1 $f; done",
        "b=$(cat ~/.ssh/id_rsa); for f in a b; do echo \"$b $f\"; done",
        "b=$(git push origin main); for f in a b; do echo \"$b $f\"; done",
        "b=$(git rev-parse HEAD) & for f in a b; do git push origin $b:$f; done",
        "PATH=$(cat names.txt); for f in a b; do git show $f; done",
        "for n in 1 2; do echo \"$n $(cat ~/.ssh/id$n)\"; done",
    ] {
        let action = action(&home, command);
        assert!(!action.starts_with("allow "), "{command}: {action}");
    }
}

#[test]
fn a_parenthesis_in_a_quoted_filter_is_no_group_beside_a_kept_value() {
    let (_root, home) = home();
    for command in [
        r#"gh api "repos/example-org/app/commits/$(git rev-parse HEAD)/status" --jq '(.state)'; g=$(git rev-parse HEAD); echo $g"#,
        r#"echo "at $(git rev-parse HEAD)"; g=$(git rev-parse HEAD); gh api repos/example-org/app/pulls --jq '.[] | select(.a) | "\(.b)"'; echo "$g""#,
        r#"gh api repos/example-org/app/pulls --jq '.[] | select(.name | IN("a","b","c","d","e","f","g","h","i","j","k","l","m","n","o","p","q","r")) | .id'"#,
        r#"gh api repos/example-org/app/pulls --jq '.[(1 - 1):2]'"#,
    ] {
        let action = action(&home, command);
        assert!(action.starts_with("allow "), "{command}: {action}");
    }
    for command in [
        r#"echo "at $(git rev-parse HEAD)"; g=$(git rev-parse HEAD); echo() { rm -rf src; }; echo $g"#,
        r#"echo "at $(git rev-parse HEAD)"; g=$(git rev-parse HEAD); g=(a b); $g"#,
        r#"echo "at $(git rev-parse HEAD)"; g=$(cat names.txt); git() { ./rig; }; git show "$g""#,
    ] {
        let action = action(&home, command);
        assert!(!action.starts_with("allow "), "{command}: {action}");
    }
}

#[test]
fn a_quoted_filter_may_hold_brackets_in_a_kept_value() {
    let (_root, home) = home();
    for command in [
        r#"for n in 7 8; do t=$(gh pr view $n --json title --jq '"\(.title)"'); echo "$n: $t"; done"#,
        r#"for n in 7 8; do echo "$n $(gh pr view $n --json title --jq '"\(.title)"')"; done"#,
        r#"for n in 7 8; do c=$(gh pr checks $n | grep -cE '(fail|pending)'); echo "$n $c"; done"#,
        r#"while true; do s=$(gh pr view 7 --json state --jq '(.state)'); echo "$s"; [ "$s" = MERGED ] && break; sleep 60; done"#,
        r#"for i in 1 2 3; do c=$(gh run view 9 --json jobs --jq '[.jobs[]|select(.status!="completed")]|length'); if [ "$c" = 0 ]; then break; fi; sleep 30; done"#,
        r#"prev=""; while true; do cur=$(gh pr view 7 --json state,headRefOid --jq '"\(.state) \(.headRefOid[0:10])"' 2>&1); if [ "$cur" != "$prev" ]; then echo "pr-7: $cur"; prev="$cur"; fi; case "$cur" in MERGED*) break;; esac; sleep 60; done"#,
    ] {
        let action = action(&home, command);
        assert!(action.starts_with("allow "), "{command}: {action}");
    }
}

#[test]
fn a_quoted_bracket_hides_no_step_of_the_loop() {
    let (_root, home) = home();
    for command in [
        r#"for n in 7 8; do t=$(gh pr view $n --json title --jq '(.title)'); rm -rf ~/projects; done"#,
        r#"for n in 7 8; do t=$(gh api repos/example-org/app/issues/$n --jq '(.body)' | sh); echo "$t"; done"#,
        r#"for n in 7 8; do t=$(gh api -X DELETE repos/example-org/app/issues/$n --jq '(.body)'); echo "$t"; done"#,
        r#"for n in 7 8; do t=$(awk 'BEGIN{system("rm -rf ~/projects")}'); echo "$t"; done"#,
        r#"for n in 7 8; do t=$(grep -E '(a|b)' ~/.ssh/id_rsa); echo "$t"; done"#,
        r#"while true; do t=$(grep -E '(a|b)' ~/.ssh/id_rsa); echo "$t"; sleep 60; done"#,
        r#"while true; do t=$(gh pr view 7 --json title --jq '(.title)'); $t; sleep 60; done"#,
        r#"while true; do t=$(gh pr view 7 --json title --jq '(.title)'); echo "$t" > ~/.zshrc; sleep 60; done"#,
    ] {
        let action = action(&home, command);
        assert!(!action.starts_with("allow "), "{command}: {action}");
    }
}
