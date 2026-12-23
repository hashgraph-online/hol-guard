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
        "node run.js $(cat f)",
        "python3 -u -B tools/report.py $(cat f)",
        "python3 -m tools.report $(cat f)",
        "python3 -I -m tools.report --since $(cat f)",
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
        "node -r $(cat f) run.js",
        "python3 -u $(cat f)",
        "python3 -I -m $(cat f)",
        "python3 -um $(cat f)",
        "python3 -W $(cat f) run.py",
        "python3 -c $(cat f)",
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

#[test]
fn an_interpreter_asked_for_its_version_is_not_refused() {
    let controls = controls(github("enabled", None), false);
    for command in [
        "echo $(node --version)",
        r#"echo "$(node --version)""#,
        r#"printf "%s\n" "$(node --version)""#,
        "echo $(python3 --version)",
        r#"[[ "$(node --version)" > "v18" ]]"#,
        r#"echo "$(git --version)" && node --version"#,
        r#"echo "ruby $(ruby -v), php $(php --version)""#,
        "echo $(node -v | cut -d. -f1)",
        "v=$(node -v | cut -d. -f1)",
        "echo `node --version`",
    ] {
        assert_ne!(decision(&controls, command).1, FAILED, "{command}");
    }
}

#[test]
fn an_interpreter_asked_for_more_than_its_version_keeps_the_failure() {
    let controls = controls(github("enabled", None), false);
    for command in [
        "echo $(node -e 1)",
        "echo $(node --version -e 1)",
        "echo $(./node --version)",
        "echo $(bash -v)",
        "echo $(python3 -v)",
        "echo $(perl -V)",
        "echo $(node --version | sh)",
        "echo $(NODE_OPTIONS=x node --version)",
        "v=$(node -v | sh); echo $v",
        "echo $(node -v | node -e 1)",
        r#"echo "out: $(ruby -v"" -e 'puts 1')""#,
        r#"echo "$(PATH="/tmp/bin" node --version)""#,
        "echo $(PATH=$(echo x) node --version)",
        r#"echo "$(LUA_INIT="x" lua -v)""#,
    ] {
        assert_eq!(decision(&controls, command).1, FAILED, "{command}");
    }
}
