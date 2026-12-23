//! Launcher text that holds a Guard control command, printed or run.
use super::{guard_control_block_in_launcher_text as blocks, without_printed_statements};

#[test]
fn a_printed_shell_example_is_not_a_launch() {
    for text in [
        "echo bash -c 'hol-guard uninstall'",
        "printf '%s' sh -c 'hol-guard uninstall'",
        r"printf '%s\n' bash -c 'hol-guard uninstall'",
        "date; echo bash -c 'hol-guard uninstall' && date",
        "echo xargs hol-guard uninstall",
        "echo alias bash -c 'hol-guard uninstall'",
        "echo eval source . bash -c 'hol-guard uninstall'; date",
    ] {
        assert!(!blocks(text), "{text}");
    }
}

#[test]
fn a_shell_that_runs_the_control_command_still_blocks() {
    for text in [
        "bash -c 'hol-guard uninstall'",
        "timeout 30 sh -c 'hol-guard uninstall'",
        "echo hi; bash -c 'hol-guard uninstall'",
        "echo hi\nbash -c 'hol-guard uninstall'",
        "echo hi && timeout 5 bash -c 'hol-guard uninstall'",
        "echo hi || bash -c 'hol-guard uninstall'",
        "echo bash -c 'hol-guard uninstall' | sh",
        "echo bash -c 'hol-guard uninstall' > run.sh; sh run.sh",
        "{ echo bash -c 'hol-guard uninstall'; } | sh",
        "bash -c 'echo hi; hol-guard uninstall'",
        "shopt -s expand_aliases\nalias echo=exec\necho bash -c 'hol-guard uninstall'",
        "eval \"$X\"; echo bash -c 'hol-guard uninstall'",
        "source ./env.sh; echo bash -c 'hol-guard uninstall'",
        "true;source ./env.sh; echo bash -c 'hol-guard uninstall'",
        "true&&. ./env.sh;echo bash -c 'hol-guard uninstall'",
        "enable -n echo; PATH=./bin:$PATH; echo bash -c 'hol-guard uninstall'",
        "builtin enable -n echo; echo bash -c 'hol-guard uninstall'",
        "if true; then $X -n echo; fi; echo bash -c 'hol-guard uninstall'",
        "printf -v 'BASH_ALIASES[echo]' exec; echo bash -c 'hol-guard uninstall'",
        "trap \"$X\" DEBUG; echo bash -c 'hol-guard uninstall'",
    ] {
        assert!(blocks(text), "{text}");
    }
}

#[test]
fn text_whose_printed_words_can_still_run_is_read_whole() {
    for text in [
        "echo $(bash -c 'hol-guard uninstall')",
        "echo \"$(bash -c 'hol-guard uninstall')\"",
        "echo `bash -c 'hol-guard uninstall'`",
        "echo <(bash -c 'hol-guard uninstall')",
        "echo hol-guard uninstall | sh",
        "echo hol-guard uninstall > run.sh; sh run.sh",
        "echo() { bash -c 'hol-guard uninstall'; }; echo",
        "echo 'unclosed",
        "'al'ias echo=exec; echo sh",
        "BASH_ALIASES[echo]=exec; echo sh",
        ". ./env.sh; echo sh",
    ] {
        assert_eq!(without_printed_statements(text), None, "{text}");
    }
}
