use super::*;

/// A real project under `/tmp`, whose files the read proofs can see. The
/// per-user temporary directory sits under a root the location screen
/// reviews on its own, so it would hide what these tests check.
fn input_project() -> (tempfile::TempDir, std::path::PathBuf) {
    let home = tempfile::Builder::new()
        .prefix("input-redirect-")
        .tempdir_in("/tmp")
        .unwrap();
    let project = home.path().join("project");
    std::fs::create_dir_all(project.join("src")).unwrap();
    for (name, body) in [
        ("out.log", "ok\n"),
        ("README.md", "readme\n"),
        ("data.json", "{}\n"),
        ("src/main.rs", "fn main() {}\n"),
        ("script.sh", "echo hi\n"),
        ("x.py", "print(1)\n"),
    ] {
        std::fs::write(project.join(name), body).unwrap();
    }
    (home, project)
}

#[test]
fn a_plain_input_redirect_from_a_project_file_reads_like_the_pipe() {
    let (home, project) = input_project();
    let binding = binding_with_layers(serde_json::json!([]));
    for command in [
        "wc -l < out.log",
        "wc -l <out.log",
        "wc -l 0< out.log",
        "wc -l 0<out.log",
        "< out.log wc -l",
        "cat < out.log",
        "grep ok < out.log",
        "head -5 < README.md",
        "sort < out.log | uniq -c",
        "jq . < data.json",
        "wc -l < src/main.rs",
        r#"echo "lines: $(wc -l < out.log)""#,
        r#"echo "body: $(< out.log)""#,
        r#"printf 'lines: %s\n' "$(wc -l < out.log)""#,
        r#"n=$(wc -l < out.log); echo "$n""#,
        "x=$(< out.log)",
    ] {
        let result = evaluate_in(&binding, command, home.path(), &project);
        assert_eq!(
            result.minimum_action, "allow",
            "{command}: {}",
            result.reason_code
        );
    }
}

#[test]
fn a_substitution_read_gets_the_verdict_of_its_pipe_spelling() {
    let (home, project) = input_project();
    let binding = binding_with_layers(serde_json::json!([]));
    for (redirected, piped) in [
        (
            r#"echo "$(wc -l < out.log)""#,
            r#"echo "$(cat out.log | wc -l)""#,
        ),
        (r#"echo "$(< out.log)""#, r#"echo "$(cat out.log)""#),
        (
            r#"[ "$(wc -l < out.log)" -gt 0 ]"#,
            r#"[ "$(cat out.log | wc -l)" -gt 0 ]"#,
        ),
    ] {
        let redirected_result = evaluate_in(&binding, redirected, home.path(), &project);
        let piped_result = evaluate_in(&binding, piped, home.path(), &project);
        assert_eq!(
            redirected_result.minimum_action, piped_result.minimum_action,
            "{redirected}: {} vs {}",
            redirected_result.reason_code, piped_result.reason_code
        );
        assert_ne!(
            redirected_result.reason_code, "native_command_extension_evaluation_failed",
            "{redirected}"
        );
    }
}

#[test]
fn an_input_redirect_that_runs_code_or_reads_a_secret_keeps_its_answer() {
    let (home, project) = input_project();
    let binding = binding_with_layers(serde_json::json!([]));
    for (command, action) in [
        // A script fed to an interpreter runs code Guard has not read.
        ("bash < script.sh", "block"),
        (r#"echo "x: $(bash < script.sh)""#, "block"),
        ("x=$(python3 < x.py)", "block"),
        // A destructive step beside the read keeps the command's answer.
        ("n=$(wc -l < out.log); rm -rf ~/notes", "block"),
    ] {
        let result = evaluate_in(&binding, command, home.path(), &project);
        assert_eq!(
            result.minimum_action, action,
            "{command}: {}",
            result.reason_code
        );
    }
    for command in [
        "cat < ~/.ssh/id_rsa",
        "wc -l < ~/.aws/credentials",
        r#"echo "k: $(cat < ~/.ssh/id_rsa)""#,
        r#"echo "k: $(wc -l < ~/.aws/credentials)""#,
    ] {
        let result = evaluate_in(&binding, command, home.path(), &project);
        assert_ne!(
            result.minimum_action, "allow",
            "{command}: {}",
            result.reason_code
        );
    }
}

/// A quoted literal target opens the same file as the bare word, and each
/// step of a list may read its own file through `<`.
#[test]
fn a_quoted_target_and_a_redirect_per_step_read_like_the_pipe() {
    let (home, project) = input_project();
    let binding = binding_with_layers(serde_json::json!([]));
    for command in [
        r#"wc -l < "out.log""#,
        r#"wc -l <"out.log""#,
        "cat <'out.log'",
        r#"head -5 < "README.md""#,
        r#"echo "lines: $(wc -l < "out.log")""#,
        "wc -l < out.log; wc -l < README.md",
        "wc -l < out.log && head -1 < README.md",
        "for f in out.log README.md; do wc -l < $f; done",
        r#"for f in out.log README.md; do wc -l <"$f"; done"#,
        r#"wc -l < "out.log"; wc -l < 'README.md'"#,
    ] {
        let result = evaluate_in(&binding, command, home.path(), &project);
        assert_eq!(
            result.minimum_action, "allow",
            "{command}: {}",
            result.reason_code
        );
    }
    for (command, action) in [
        (r#"bash < "script.sh""#, "block"),
        ("wc -l < out.log; bash < script.sh", "block"),
        ("for f in script.sh x.py; do bash < $f; done", "block"),
    ] {
        let result = evaluate_in(&binding, command, home.path(), &project);
        assert_eq!(
            result.minimum_action, action,
            "{command}: {}",
            result.reason_code
        );
    }
    for command in [
        r#"wc -l < "/Users/nobody/.ssh/id_rsa""#,
        "wc -l < out.log; cat < ~/.ssh/id_rsa",
        r#"wc -l < out.log; wc -l < "/Users/nobody/.aws/credentials""#,
        "for f in id_rsa id_ed25519; do cat < /Users/nobody/.ssh/$f; done",
    ] {
        let result = evaluate_in(&binding, command, home.path(), &project);
        assert_ne!(
            result.minimum_action, "allow",
            "{command}: {}",
            result.reason_code
        );
    }
}
