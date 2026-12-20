//! A bare `env` launch and a literal here-string feed a program this text
//! already names, so they reach the owners' floor instead of an evaluation
//! failure that leaves no approval to give.
use super::here_string::input_here_string;
use super::tests::{controls, decision, github};

const FAILED: &str = "native_command_extension_evaluation_failed";

#[test]
fn an_env_that_only_clears_or_unsets_reaches_the_floor_of_its_program() {
    let controls = controls(serde_json::json!([]), false);
    for command in [
        "env git status",
        "env -i git status",
        "env --ignore-environment git log -1",
        "env ssh web-1 uptime",
        "env -i ssh -N -L 8080:db.example:5432 web-1",
        "nohup env git status &",
        "timeout 5 env git status",
        "env -i timeout 5 git status",
    ] {
        let (action, code) = decision(&controls, command);
        assert_ne!(code, FAILED, "{command}");
        assert_eq!(action, "review", "{command}: {code}");
    }
    // A dump still reaches its own floor.
    for command in ["env", "env -0", "env | grep PATH"] {
        assert_eq!(decision(&controls, command).0, "review", "{command}");
    }
}

#[test]
fn an_env_that_changes_more_than_the_environment_keeps_the_failure() {
    let controls = controls(serde_json::json!([]), false);
    for command in [
        // `-S` splits its value into a command of its own.
        "env -S'sh -c id'",
        // `-C` runs the program in another directory.
        "env -C /tmp ls",
        // An assignment after an option is not screened like a plain prefix.
        "env -i LD_PRELOAD=./x.so git status",
        "env LD_PRELOAD=./x.so git status",
        // `env` counts any word holding `=` as an assignment, not only a
        // shell name, so this one does not stand for the program.
        "env -i A-B=1 LD_PRELOAD=./x.so git status",
    ] {
        assert_eq!(
            decision(&controls, command),
            ("block".to_owned(), FAILED.to_owned()),
            "{command}"
        );
    }
}

#[test]
fn a_literal_here_string_reaches_the_floor_of_its_program() {
    let controls = controls(serde_json::json!([]), false);
    for command in [
        "git status <<< x",
        "git apply <<< x",
        "ssh web-1 uptime <<< x",
        "ssh web-1 'bash -s' <<< 'uptime'",
        "ssh web-1 sh <<< \"uptime\"",
        "kubectl apply -f - <<< x",
        "base64 -d <<< aGk=",
        "git status <<< x > out.txt",
    ] {
        let (action, code) = decision(&controls, command);
        assert_ne!(code, FAILED, "{command}");
        assert_eq!(action, "review", "{command}: {code}");
    }
}

#[test]
fn a_here_string_that_expands_or_feeds_a_shell_keeps_the_failure() {
    let controls = controls(serde_json::json!([]), false);
    for command in [
        "git status <<< \"$(cat f)\"",
        "git status <<< \"$HOME\"",
        "git status <<< x | sh",
        "bash <<< 'ls'",
        "python3 <<< 'print(1)'",
    ] {
        assert_eq!(decision(&controls, command).0, "block", "{command}");
    }
}

#[test]
fn a_disabled_permission_still_blocks_behind_env_and_a_here_string() {
    let controls = controls(
        github("enabled", Some("command.github.permission.mutate-remote")),
        false,
    );
    for command in [
        "env -i gh pr merge 12",
        "env -i gh pr comment 12 --body x",
        "gh pr merge 12 <<< x",
        "gh pr comment 12 --body-file - <<< x",
    ] {
        assert_eq!(decision(&controls, command).0, "block", "{command}");
    }
    // The spelling the parser already models keeps its own decision.
    assert_eq!(
        decision(&controls, "env gh pr merge 12"),
        decision(&controls, "gh pr merge 12")
    );
}

#[test]
fn only_a_single_unquoted_literal_here_string_is_read() {
    for text in [
        "git status <<< x",
        "git status <<<x",
        "ssh web-1 'bash -s' <<< 'uptime'",
        "git status <<< \"plain words\" > out.txt",
    ] {
        assert!(input_here_string(text), "{text}");
    }
    for text in [
        "git status <<< $x",
        "git status <<< \"$x\"",
        "git status <<< `id`",
        "git status <<< 'a'b",
        "git status <<< 'one\ntwo'",
        "git status <<< x <<< y",
        "cat <<EOF <<< x",
        "echo '<<<' x",
        "git status <<<",
    ] {
        assert!(!input_here_string(text), "{text}");
    }
}

/// Only the command the here-string belongs to is read, so a later line keeps
/// the failure instead of reaching a floor that never saw it.
#[test]
fn a_here_string_followed_by_another_line_keeps_the_failure() {
    let controls = controls(serde_json::json!([]), false);
    for command in [
        "git status <<< x\nbash /tmp/task.sh",
        "git status <<< x\r\nbash /tmp/task.sh",
        "ssh web-1 uptime <<< 'x'\nsh ./run.sh",
    ] {
        assert!(!input_here_string(command), "{command:?}");
        assert_eq!(decision(&controls, command).1, FAILED, "{command:?}");
    }
}

/// A dump behind another prefix still runs no program.
#[test]
fn an_env_dump_behind_exec_is_not_an_unread_program() {
    let controls = controls(serde_json::json!([]), false);
    for command in ["exec env -0", "exec env"] {
        let (bare_action, _) = decision(&controls, command.trim_start_matches("exec "));
        let (action, code) = decision(&controls, command);
        assert_ne!(code, FAILED, "{command}");
        assert_eq!(action, bare_action, "{command}");
    }
}
