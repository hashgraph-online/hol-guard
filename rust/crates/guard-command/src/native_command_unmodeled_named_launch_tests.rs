use super::super::tests::{controls, decision, github};
use super::without_named_launches;

const FAILED: &str = "native_command_extension_evaluation_failed";

#[test]
fn a_loop_running_a_named_module_beside_a_kept_lookup_is_reviewed() {
    let controls = controls(github("enabled", None), false);
    for command in [
        "export REV=$(git rev-parse HEAD); for j in 1 2; do python3 -m pytest -q $j; done",
        "export REV=$(git rev-parse HEAD); if true; then python3 -m pytest -q; fi",
        "for j in 1 2; do rev=$(git rev-parse HEAD~$j); python3 -m pytest -q; done",
        "for j in 1 2; do rev=$(git rev-parse HEAD~$j); python3 -m pytest -q $rev; done",
        "if true; then rev=$(git rev-parse HEAD); python3 -m pytest -q; fi",
        "REV=$(git rev-parse HEAD) make check; for j in 1 2; do python3 -m pytest -q; done",
        "rev=$(git rev-parse HEAD); for j in 1 2; do timeout 60 python3 -m pytest -q $rev; done",
        "rev=$(git rev-parse HEAD); for j in 1 2; do timeout 60 make check $rev; done",
        "export REV=$(git rev-parse HEAD); python3 -m pytest -q | while read line; do echo $line; done",
    ] {
        assert_eq!(decision(&controls, command).0, "review", "{command}");
    }
}

#[test]
fn a_looked_up_value_that_becomes_the_program_keeps_the_failure() {
    let controls = controls(github("enabled", None), false);
    for command in [
        "s=$(cat a); for j in 1 2; do bash -c \"$s\"; done",
        "s=$(cat a); for j in 1 2; do bash $s; done",
        "s=$(cat a); for j in 1 2; do python3 -m $s; done",
        "s=$(cat a); for j in 1 2; do python3 -c \"$s\"; done",
        "s=$(cat a); for j in 1 2; do echo \"$s\" | bash; done",
        "s=$(cat a); for j in 1 2; do timeout 60 bash $s; done",
        "s=$(cat a); for j in 1 2; do timeout 60 $s; done",
        "s=$(cat a); for j in 1 2; do $s -m pytest; python3 -m pytest -q; done",
        "s=$(cat a); for j in 1 2; do python3 -m pytest -q; eval \"$s\"; done",
        "s=$(cat a); for j in 1 2; do python3 -m pytest -q; . $s; done",
        "s=$(cat a); for j in 1 2; do trap \"$s\" EXIT; python3 -m pytest -q; done",
        "s=$(cat a); for j in 1 2; do alias python3=\"$s\"; python3 -m pytest -q; done",
        "s=$(cat a); for j in 1 2; do env $s python3 -m pytest -q; done",
        "f() { bash \"$1\"; }; s=$(cat a); for j in 1 2; do f $s; python3 -m pytest -q; done",
        "s=$(cat a); for j in 1 2; do find . -name $s -exec bash {} \\;; python3 -m pytest -q; done",
    ] {
        assert_eq!(
            decision(&controls, command),
            ("block".to_owned(), FAILED.to_owned()),
            "{command}"
        );
    }
}

#[test]
fn a_name_that_steers_programs_keeps_the_failure() {
    let controls = controls(github("enabled", None), false);
    for command in [
        "for j in 1 2; do PATH=$(cat p); python3 -m pytest -q; done",
        "for j in 1 2; do PYTHONPATH=$(cat p); python3 -m pytest -q; done",
        "for BASH_ENV in $(cat p); do timeout 60 bash -l tools/show.sh; done",
        "for f in $(cat p); do export PYTHONPATH=$f; python3 -m pytest -q; done",
        "for f in $(cat p); do PYTHONPATH=$f python3 -m pytest -q; done",
        "export LD_PRELOAD=$(cat p); for j in 1 2; do python3 -m pytest -q; done",
        "s=$(cat a); for j in 1 2; do read PATH < l; python3 -m pytest -q $s; done",
        "s=$(cat a); for j in 1 2; do > log read PATH < l; bash a.sh $s; done",
        "s=$(cat a); for j in 1 2; do bash ?c \"$s\"; done",
        "s=$(cat a); for j in 1 2; do read -r < l PATH; python3 -m pytest -q $s; done",
        "s=$(cat a); for j in 1 2; do read -r <l PATH; python3 -m pytest -q $s; done",
    ] {
        assert_eq!(
            decision(&controls, command),
            ("block".to_owned(), FAILED.to_owned()),
            "{command}"
        );
    }
}

#[test]
fn only_a_launch_that_names_its_script_first_is_left_out() {
    for (text, read) in [
        ("do bash a.sh $j", Some("do true a.sh $j")),
        (
            "do  .venv/bin/python -m pytest -q",
            Some("do  true -m pytest -q"),
        ),
        (
            "node a.mjs é; bash a.sh | sort",
            Some("true a.mjs é; true a.sh | sort"),
        ),
        ("do timeout 5m make check", Some("do make check")),
        ("do timeout 60 bash a.sh", Some("do true a.sh")),
        ("do timeout 60 bash -c x", Some("do bash -c x")),
        ("bash a.sh; sh -c \"$s\"", Some("true a.sh; sh -c \"$s\"")),
        ("bash $s", None),
        ("bash ?c \"$s\"", None),
        ("bash [-]c x", None),
        ("bash a.sh *.txt", Some("true a.sh *.txt")),
        ("do > log read PATH; bash a.sh", None),
        ("do >log read PATH; bash a.sh", None),
        ("2> log export PATH=/srv/bin; bash a.sh", None),
        ("do > log bash a.sh", Some("do > log true a.sh")),
        ("read -r < l PATH; bash a.sh", None),
        ("read -r 0<l PATH; bash a.sh", None),
        ("export > l PATH=/srv/bin; bash a.sh", None),
        (
            "read -r < l name; bash a.sh",
            Some("read -r < l name; true a.sh"),
        ),
        ("bash", None),
        ("bash -s a.sh", None),
        ("\"bash\" a.sh", None),
        ("echo bash a.sh", None),
        ("timeout 60 $s", None),
        ("timeout $s bash a.sh", None),
        ("IFS=x; bash a.sh", None),
        ("unset x; bash a.sh", None),
        ("read -r PATH; bash a.sh", None),
        ("read -r -aPATH < l; bash a.sh", None),
        ("read -raPATH < l; bash a.sh", None),
        (
            "read -ra names < l; bash a.sh",
            Some("read -ra names < l; true a.sh"),
        ),
        ("export PATH; bash a.sh", None),
        ("bash a.sh 'open", None),
    ] {
        assert_eq!(without_named_launches(text).as_deref(), read, "{text}");
    }
}
