//! A setting whose value names nothing to load does not end a command list
//! beside Git in a block nobody can approve.
use super::tests::{controls, decision, github};
use crate::pretool::quiet_setting;

const FAILED: &str = "native_command_extension_evaluation_failed";

fn unreviewable(command: &str) -> bool {
    let controls = controls(github("enabled", None), false);
    let (action, reason) = decision(&controls, command);
    action == "block" && reason == FAILED
}

#[test]
fn a_quiet_setting_beside_git_leaves_the_list_reviewable() {
    for command in [
        "GIT_PAGER=cat git log -3; npm test",
        "PAGER= git log -3; npm test",
        "GIT_OPTIONAL_LOCKS=0 git status; npm test",
        "git status; GIT_PAGER=cat npm test",
        "git status; NODE_OPTIONS=--max-old-space-size=4096 npm test",
        "GIT_EDITOR=true git rebase --continue",
        "GIT_SEQUENCE_EDITOR=: git rebase -i HEAD~2; npm test",
        "AWS_PAGER='' aws s3 ls; git status",
    ] {
        let controls = controls(github("enabled", None), false);
        let (action, reason) = decision(&controls, command);
        assert_ne!(action, "block", "{command}: {reason}");
    }
}

#[test]
fn a_setting_that_names_a_program_or_a_file_keeps_its_answer() {
    for command in [
        "GIT_PAGER=./tools/page git log -3; bash tools/check.sh",
        "GIT_PAGER=cat GIT_PAGER=./tools/page git log -3; bash tools/check.sh",
        "GIT_EDITOR=./tools/edit git rebase --continue; bash tools/check.sh",
        "git status; NODE_OPTIONS=--require=./hook.js node tools/check.mjs",
        "git status; NODE_OPTIONS='--max-old-space-size=4096 --require=./hook.js' node tools/check.mjs",
        "git status; PAGER=cat LD_PRELOAD=./hook.so bash tools/check.sh",
        "git status; PAGER=cat BASH_ENV=./hook.sh bash tools/check.sh",
        "git status; GIT_PAGER=$PAGE bash tools/check.sh",
    ] {
        assert!(unreviewable(command), "{command}");
    }
}

#[test]
fn only_values_that_load_nothing_are_quiet() {
    for (name, value) in [
        ("GIT_PAGER", "cat"),
        ("AWS_PAGER", ""),
        ("GIT_EDITOR", "true"),
        ("EDITOR", ":"),
        ("GIT_OPTIONAL_LOCKS", "0"),
        ("NODE_OPTIONS", "--max-old-space-size=4096"),
    ] {
        assert!(quiet_setting(name, value), "{name}={value}");
    }
    for (name, value) in [
        ("GIT_PAGER", "less"),
        ("GIT_PAGER", "cat x"),
        ("GIT_EDITOR", "vim"),
        ("GIT_EDITOR", ""),
        ("NODE_OPTIONS", "--import=./hook.mjs"),
        ("GIT_SSH_COMMAND", "true"),
        ("BASH_ENV", ""),
        ("LD_PRELOAD", ""),
        ("PATH", ""),
    ] {
        assert!(!quiet_setting(name, value), "{name}={value}");
    }
}
