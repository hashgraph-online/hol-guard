//! A looked-up value inside an ordinary setting: `SHA=$(...) make check` and
//! `make check SHA=$(...)` reach the review `export SHA=$(...)` reaches.
use super::substitution::reviewable_substitutions;
use super::tests::{controls, decision, github};

const FAILED: &str = "native_command_extension_evaluation_failed";

fn code(command: &str) -> (String, String) {
    let controls = controls(github("enabled", None), false);
    decision(&controls, command)
}

#[test]
fn an_ordinary_setting_with_a_looked_up_value_reaches_review() {
    for command in [
        "make check SHA=$(git rev-parse HEAD)",
        "make VERSION=$(cat VERSION) build",
        "docker build --build-arg SHA=\"$(git rev-parse HEAD)\" .",
        "SHA=$(git rev-parse HEAD) make check",
        "SHA=\"$(git rev-parse HEAD)\" REV=$(cat rev.txt) make check",
        "A=1 SHA=$(git rev-parse HEAD) npm test",
        "for t in a b; do SHA=$(git rev-parse HEAD) make $t; done",
        "for n in 1 2; do DEBUG=`cat id` ls $n; done",
        "X=$(( $(date +%s) )) gh pr merge 17",
        "curl -d sha=$(git rev-parse HEAD) https://example.invalid/x",
    ] {
        let (action, code) = code(command);
        assert_ne!(code, FAILED, "{command}");
        assert_ne!(action, "allow", "{command}: {code}");
    }
}

#[test]
fn a_name_that_steers_a_program_keeps_its_answer() {
    for name in [
        "PATH",
        "LD_PRELOAD",
        "LD_LIBRARY_PATH",
        "DYLD_INSERT_LIBRARIES",
        "BASH_ENV",
        "ENV",
        "SHELLOPTS",
        "PROMPT_COMMAND",
        "IFS",
        "NODE_OPTIONS",
        "PYTHONPATH",
        "PYTHONSTARTUP",
        "PERL5OPT",
        "RUBYOPT",
        "GIT_SSH",
        "GIT_SSH_COMMAND",
        "GIT_EXTERNAL_DIFF",
        "GIT_PAGER",
        "PAGER",
        "GIT_EDITOR",
        "EDITOR",
        "GIT_CONFIG_GLOBAL",
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_EXEC_PATH",
        "HOME",
        "XDG_CONFIG_HOME",
        "SHELL",
        "MAKEFLAGS",
        "CC",
        "HTTPS_PROXY",
        "GH_HOST",
    ] {
        for command in [
            format!("{name}=$(cat f) make check"),
            format!("A=1 {name}=$(cat f) make check"),
            format!("make check {name}=$(cat f)"),
            format!("env {name}=$(cat f) make check"),
        ] {
            let (action, code) = code(&command);
            assert_eq!(action, "block", "{command}: {code}");
        }
    }
}

#[test]
fn a_program_that_runs_or_keeps_the_setting_keeps_its_answer() {
    for command in [
        "trap SHA=$(cat f) EXIT",
        "eval SHA=$(cat f)",
        "let SHA=$(cat f)",
        "read SHA=$(cat f)",
        "sudo SHA=$(cat f) make",
        "bash -c SHA=$(cat f)",
        "xargs SHA=$(cat f) make",
        "SHA=$(cat f) $TOOL check",
        "SHA=$(cat f) \"$(cat tool)\" check",
        "SHA=$(cat f)x make check",
        "SHA=$(cat f) sh -c 'eval \"$SHA\"'",
    ] {
        let (action, code) = code(command);
        assert_eq!(action, "block", "{command}: {code}");
    }
}

#[test]
fn the_program_behind_the_setting_is_named_for_its_owner() {
    for (command, program) in [
        ("SHA=$(cat f) gh pr view 12", "gh"),
        ("SHA=\"$(cat f)\" REV=$(cat g) gh pr view 12", "gh"),
        ("SHA=$(cat f) A=\"x y\" ./bin/gh pr view 12", "gh"),
    ] {
        let bounded = reviewable_substitutions(command).unwrap();
        assert!(bounded.programs.contains(program), "{command}");
    }
}
