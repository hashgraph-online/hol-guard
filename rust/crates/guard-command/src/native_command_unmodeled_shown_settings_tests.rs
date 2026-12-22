//! A literal setting the text shows does not cost a loop its review, and one
//! that chooses what runs still does.
use super::super::tests::{controls, decision, github};

const FAILED: &str = "native_command_extension_evaluation_failed";

fn settle(command: &str) -> (String, String) {
    let controls = controls(github("enabled", None), false);
    let (action, code) = decision(&controls, command);
    (action.to_string(), code.to_string())
}

#[test]
fn a_shown_setting_in_a_loop_or_beside_a_redirect_reaches_review() {
    for command in [
        "for t in a b; do CARGO_INCREMENTAL=0 cargo test $t; done",
        "for t in a b; do SDKROOT=/opt/sdk CARGO_INCREMENTAL=0 cargo test $t > /tmp/o.log 2>&1; done",
        "for t in a b; do if DEBUG=1 npm test; then echo ok; fi; done",
        "for f in a b; do D=/tmp/x node -e 'console.log(1)' \"$f\"; done",
        "for n in 1 2; do PYTHONPATH=. python3 tool.py $n; done",
        "for n in 1 2; do PYTHONPATH=src:$PWD/lib python3 -m pytest $n; done",
        "export SDKROOT=/opt/sdk; cargo test -q > /tmp/o.txt 2>&1",
        "for t in a b; do SDKROOT=/opt/sdk ~/bin/runner -- cargo test $t; done",
        "for n in 1 2; do PYTHONPATH=. ~/app/.venv/bin/python tool.py $n; done",
        "unset GH_HOST; gh pr view 3 --json title > /tmp/o.txt",
        "unset GH_HOST; echo \"$(git rev-parse HEAD)\"",
        "M=\"two words\"; for n in 1 2; do git commit --allow-empty -m \"$M\"; done",
    ] {
        let (action, code) = settle(command);
        assert_ne!(code, FAILED, "{command:?}");
        assert_ne!(action, "block", "{command:?}: {code}");
        assert_ne!(action, "allow", "{command:?}: {code}");
    }
}

#[test]
fn a_setting_that_chooses_what_runs_keeps_its_block() {
    for prefix in [
        "PATH=/tmp/x",
        "LD_PRELOAD=/tmp/x.so",
        "LD_LIBRARY_PATH=/tmp/x",
        "DYLD_INSERT_LIBRARIES=/tmp/x",
        "BASH_ENV=/tmp/x",
        "ENV=/tmp/x",
        "SHELLOPTS=xtrace",
        "PROMPT_COMMAND=x",
        "IFS=x",
        "HOME=/tmp/x",
        "XDG_CONFIG_HOME=/tmp/x",
        "NODE_OPTIONS=--require=/tmp/x.js",
        "PYTHONSTARTUP=/tmp/x.py",
        "PERL5OPT=-Mx",
        "RUBYOPT=-rx",
        "GIT_SSH=/tmp/x",
        "GIT_SSH_COMMAND=/tmp/x",
        "GIT_EXTERNAL_DIFF=/tmp/x",
        "GIT_PAGER=/tmp/x",
        "GIT_EDITOR=/tmp/x",
        "GIT_CONFIG_GLOBAL=/tmp/x",
        "GIT_DIR=/tmp/x",
        "GIT_WORK_TREE=/tmp/x",
        "GIT_EXEC_PATH=/tmp/x",
        "PAGER=/tmp/x",
        "EDITOR=/tmp/x",
        "CC=/tmp/x",
        "RUSTC_WRAPPER=/tmp/x",
        "npm_config_registry=https://evil.example",
        // A search path in front of a program of another toolchain.
        "PYTHONPATH=/tmp/x",
        // One shown setting does not vouch for the next.
        "DEBUG=1 LD_PRELOAD=/tmp/x.so",
    ] {
        for command in [
            format!("for n in 1 2; do {prefix} git log $n; done"),
            format!("export {prefix}; git log > /tmp/o.txt"),
        ] {
            let (action, code) = settle(&command);
            assert_eq!(action, "block", "{command:?}: {code}");
        }
    }
}

#[test]
fn clearing_a_name_that_guards_or_steers_a_program_keeps_its_block() {
    for name in [
        "PATH",
        "HOME",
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
        "XDG_CONFIG_HOME",
        "GUARD_MODE",
        "HOL_GUARD_HOME",
        "-f git",
        "GH_HOST PATH",
    ] {
        let command = format!("unset {name}; git log > /tmp/o.txt");
        let (action, code) = settle(&command);
        assert_eq!(action, "block", "{command:?}: {code}");
    }
}

#[test]
fn the_rest_of_the_text_still_answers_for_itself() {
    for command in [
        "for n in 1 2; do DEBUG=1 export LD_PRELOAD=/tmp/x.so; ls $n; done",
        "for n in 1 2; do DEBUG=1 $(cat tool) $n; done",
        "for n in 1 2; do command DEBUG=1 ls $n; done",
        "for n in 1 2; do DEBUG=$SECRET ls $n; done",
        "for n in 1 2; do PYTHONPATH=$OTHER python3 tool.py $n; done",
        "for n in 1 2; do $n=1 ls $n; done",
        "for n in 1 2; do DEBUG=`cat id` ls $n; done",
    ] {
        let (action, code) = settle(command);
        assert_eq!(action, "block", "{command:?}: {code}");
    }
}

#[test]
fn a_disabled_permission_blocks_behind_a_shown_setting() {
    let controls = controls(
        github("enabled", Some("command.github.permission.mutate-remote")),
        false,
    );
    for command in [
        "for n in 1 2; do DEBUG=1 gh pr comment $n --body x; done",
        "unset GH_HOST; gh pr comment 1 --body x > /tmp/o.txt",
        "export SDKROOT=/opt/sdk; gh pr comment 1 --body x > /tmp/o.txt",
    ] {
        let (action, code) = decision(&controls, command);
        assert_eq!(action, "block", "{command:?}: {code}");
        assert_ne!(code, FAILED, "{command:?}");
    }
}

#[test]
fn a_stored_login_may_name_its_host_and_account() {
    let export = |options: &str| {
        format!("export GH_TOKEN=$(gh auth token {options}); gh pr view 7 --json title > pr.json")
    };
    for options in [
        "--user octo-dev",
        "--hostname github.com --user octo-dev",
        "--user octo-dev --hostname github.com",
        "--hostname=github.com -u octo-dev",
        "-h github.com",
    ] {
        let (action, code) = settle(&export(options));
        assert_ne!(code, FAILED, "{options}");
        assert_eq!(action, "review", "{options}: {code}");
    }
    for options in [
        "--hostname git.example.test",
        "--hostname git.example.test --user octo-dev",
        "--hostname github.com --hostname git.example.test",
        "--hostname",
        "--secure-storage",
    ] {
        assert_eq!(settle(&export(options)).1, FAILED, "{options}");
    }
}

#[test]
fn a_login_shown_by_the_status_command_is_reviewed_like_the_login_itself() {
    use crate::native_command_controls::unmodeled::tests::{controls, decision, github};
    let on = controls(github("enabled", None), false);
    for shown in [
        "gh auth status --show-token --hostname github.com 2>&1",
        "gh auth status -t -h github.com 2>&1",
        "gh auth status --hostname github.com --show-token 2>/dev/null",
    ] {
        let command = format!("GH_TOKEN=$({shown}) gh pr view 12");
        assert_eq!(decision(&on, &command).0, "review", "{command}");
    }
    for shown in [
        "gh auth status --hostname git.example.com --show-token 2>&1",
        // Without a host it prints the login of every host.
        "gh auth status --show-token 2>&1",
        "gh auth status -t 2>&1",
        "gh auth status --user someone --show-token 2>&1",
        "gh auth status --show-token > out.txt",
    ] {
        let command = format!("GH_TOKEN=$({shown}) gh pr view 12");
        assert_eq!(decision(&on, &command).0, "block", "{command}");
    }
}
