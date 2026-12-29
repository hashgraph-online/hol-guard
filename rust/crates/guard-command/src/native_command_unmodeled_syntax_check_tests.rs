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

#[test]
fn a_disabled_program_beside_a_syntax_check_still_blocks() {
    let controls = controls(github("disabled", None), false);
    let command = "for f in a.sh b.sh; do bash -n \"$f\"; done; gh repo view example-org/app";
    assert_eq!(decision(&controls, command).0, "block");
}
