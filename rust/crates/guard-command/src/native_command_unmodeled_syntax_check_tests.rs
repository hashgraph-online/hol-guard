//! `bash -n deploy.sh` parses a script and runs none of it, so it does not
//! take the review away from the steps it stands beside.
use super::tests::{controls, decision, github};

const FAILED: &str = "native_command_extension_evaluation_failed";

#[test]
fn a_syntax_check_beside_other_steps_keeps_the_review() {
    let controls = controls(serde_json::json!([]), false);
    for check in [
        "bash -n /tmp/hg-absent/a.sh",
        "bash -n a.sh b.sh",
        "sh -n ./configure && echo ok",
        "zsh -nv setup.zsh 2>&1 | head -5",
        "if bash -n a.sh; then echo ok; fi",
        "for f in a.sh b.sh; do bash -n \"$f\" && echo \"$f\"; done",
        "for f in scripts/*.sh; do bash -n \"$f\"; done",
        "for f in a.sh b.sh; do [ -f \"$f\" ] && bash -n \"$f\" && echo \"${f%.sh}\"; done",
        "for f in a.sh b.sh; do if [ -f \"$f\" ]; then bash -n \"$f\"; fi; done",
        "bash -n \"./pre -flight.sh\"",
    ] {
        for command in [
            format!("{check}\npython3 - <<'PY'\nprint(1)\nPY"),
            format!("cat > notes.txt <<'E'\nhello\nE\n{check}"),
        ] {
            let (action, code) = decision(&controls, &command);
            assert_eq!(
                (action.as_str(), code.as_str()),
                ("review", "native_command_review_required"),
                "{command}"
            );
        }
    }
}

/// None of these is only a check: the option is missing, turned off again,
/// hidden in a name, or the shell takes its program from somewhere else.
#[test]
fn a_shell_that_may_run_its_script_keeps_the_block() {
    let controls = controls(github("enabled", None), false);
    for launch in [
        "bash $f",
        "bash \"$f\"",
        "bash +n \"$f\"",
        "bash -n +n \"$f\"",
        "bash -n $f",
        "bash -n \"$f\" a.sh",
        "bash -n \"${f:-+n}\" a.sh",
        "bash -n \"$@\"",
        "bash -no noexec \"$f\"",
        "bash -n -c \"$f\"",
        "bash -n -s \"$f\"",
        "bash -n --rcfile \"$f\"",
        "fish -n \"$f\"",
        "./bash -n \"$f\"",
        "bash -n a.sh; bash \"$f\"",
        "bash -n \"$f\"; sudo bash \"$f\"",
        "bash -n \"$f\"; env bash \"$f\"",
        "bash -n \"$f\" && \\bash \"$f\"",
    ] {
        let command = format!("for f in scripts/*.sh; do {launch}; done");
        let (action, code) = decision(&controls, &command);
        assert_eq!(
            (action.as_str(), code.as_str()),
            ("block", FAILED),
            "{command}"
        );
    }
}

/// Quoted, a name is one word, but `+n` in it turns the check off and the
/// shell then runs its input.
#[test]
fn a_name_the_text_does_not_show_to_hold_a_script_keeps_the_block() {
    let controls = controls(github("enabled", None), false);
    for command in [
        "bash -n \"$f\"",
        "f=+n; bash -n \"$f\"",
        "for f in +n; do bash -n \"$f\"; done",
        "for f in *; do bash -n \"$f\"; done",
        "for f in $LIST; do bash -n \"$f\"; done",
        "for f; do bash -n \"$f\"; done",
        "for f in a.sh; do f=+n; bash -n \"$f\"; done",
        "for f in a.sh; do read f; bash -n \"$f\"; done",
        "for f in a.sh; do echo \"${f:=+n}\"; bash -n \"$f\"; done",
        "for f in a.sh; do eval \"$x\"; bash -n \"$f\"; done",
        "for f in a.sh; do echo \"$f\"; done; bash -n \"$f\"",
        "bash -n \"$f\"; for f in a.sh; do echo \"$f\"; done",
        "for g in a.sh; do bash -n \"$f\"; done",
        "for f in scripts/*.sh; do bash -n \"$f\"; bash \"$f\"; done",
        "for f in a.sh; do n=$'\\x66'; printf -v \"$n\" %s +n; bash -n \"$f\"; done",
        "for f in a.sh; do printf -v \"$n\" %s +n && bash -n \"$f\"; done",
        "for f in a.sh; do { read \"$n\"; }; bash -n \"$f\"; done",
        "for f in a.sh; do g=+n; bash -n \"$f\"; done",
        "trap 'printf -v \"$n\" +n' DEBUG; for f in a.sh; do bash -n \"$f\"; done",
        "echo() { printf -v \"$n\" +n; }; for f in a.sh; do echo; bash -n \"$f\"; done",
        "declare -n \"$n=x\"; for f in x; do bash -n \"$f\"; done",
    ] {
        let command = format!("cat > notes.txt <<'E'\nhello\nE\n{command}");
        let (action, code) = decision(&controls, &command);
        assert_eq!(
            (action.as_str(), code.as_str()),
            ("block", FAILED),
            "{command}"
        );
    }
}

#[test]
fn a_node_check_and_a_shell_check_in_one_loop_are_not_blocked() {
    let controls = controls(serde_json::json!([]), false);
    for command in [
        "for n in 1 2; do node --check app.js; bash -n setup.sh; done",
        "for f in a.sh b.sh; do node --check app.js && bash -n \"$f\"; done",
    ] {
        assert_ne!(decision(&controls, command).0, "block", "{command}");
    }
}

#[test]
fn a_disabled_program_beside_a_syntax_check_still_blocks() {
    let controls = controls(github("disabled", None), false);
    let command = "for f in a.sh b.sh; do bash -n \"$f\"; done; gh repo view example-org/app";
    assert_eq!(decision(&controls, command).0, "block");
}
