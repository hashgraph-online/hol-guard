//! A substitution that prints an argument for a script the text names reaches
//! the review card the same command with the argument typed out gets.
use super::substitution::bounded_substitutions;
use super::tests::{controls, decision, github};

const FAILED: &str = "native_command_extension_evaluation_failed";

#[test]
fn a_substitution_that_prints_a_script_argument_is_bounded() {
    for command in [
        "bash scripts/run.sh $(git rev-parse HEAD | cut -c1-12)",
        "bash scripts/run.sh $(git rev-parse HEAD)",
        r#"bash ./tools/check.sh 42 "$(cat VERSION)""#,
        "sh tools/notify.sh $(date +%s)",
        "python3 tools/report.py --since $(git log -1 --format=%cs)",
        "cd tools && bash run.sh $(git rev-parse --short HEAD) > /tmp/run.log 2>&1",
    ] {
        assert!(bounded_substitutions(command).is_some(), "{command}");
    }
}

#[test]
fn a_substitution_an_interpreter_could_run_keeps_the_failure() {
    let controls = controls(github("enabled", None), false);
    for command in [
        // The output is the code, the file that runs or an option value.
        "bash -c $(cat f)",
        "bash $(cat f)",
        "bash $(cat f) run.sh",
        "bash -x run.sh $(cat f)",
        "bash +O extglob $(cat f)",
        "python3 -m $(cat f)",
        "python3 - $(cat f)",
        "node inspect $(cat f)",
        "node run.js $(cat f)",
        // The script word is built from something the text does not hold.
        "bash $SCRIPT $(cat f)",
        "bash run$(echo x).sh $(cat f)",
        "bash run.sh$(cat f)",
        // Launchers and other interpreters are not script runners.
        "sudo bash run.sh $(cat f)",
        "xargs bash run.sh $(cat f)",
        "eval run.sh $(cat f)",
        "source run.sh $(cat f)",
        "awk -f prog.awk $(cat f)",
    ] {
        assert!(bounded_substitutions(command).is_none(), "{command}");
        assert_eq!(decision(&controls, command).1, FAILED, "{command}");
    }
}
