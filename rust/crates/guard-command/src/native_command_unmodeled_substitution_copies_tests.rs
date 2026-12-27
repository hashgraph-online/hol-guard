//! A name built from a kept lookup is followed like the lookup's own name.
use super::super::super::tests::{controls, decision, github};
use super::super::reviewable_substitutions;

const FAILED: &str = "native_command_extension_evaluation_failed";

#[test]
fn a_name_built_from_a_lookup_reaches_a_person() {
    let controls = controls(github("enabled", None), false);
    for command in [
        "S=$(cat VERSION); B=out/$S; ls $B",
        "S=$(cat VERSION); B=out/$S",
        "S=$(cat VERSION); B=$S",
        "S=$(cat VERSION)\nB=\"out/$S\"\nls \"$B\"\n",
        "S=$(cat VERSION); B=$S/x; echo $B",
        "S=$(git rev-parse HEAD); B=out/$S; ls $B",
        "S=$(cat VERSION); B=out/$S; C=$B/logs; ls $C",
        "S=$(cat VERSION); B=out/$S C=log-$S; ls $B $C",
        "S=$(cat VERSION); if true; then B=out/$S; ls $B; fi",
        "for f in a b; do S=$(cat $f); B=out/$S; ls $B; done",
        "S=$(gh pr view 1); B=out/$S; gh pr view $B",
    ] {
        let (action, reason) = decision(&controls, command);
        assert_ne!(reason, FAILED, "{command}");
        assert_ne!(action, "block", "{command}");
    }
}

#[test]
fn a_name_built_from_a_lookup_that_steers_keeps_the_failure() {
    let controls = controls(github("enabled", None), false);
    for command in [
        "S=$(cat VERSION); B=out/$S; $B",
        "S=$(cat VERSION); B=out/$S; \"$B\" --version",
        "S=$(cat VERSION); B=out/$S; bash $B",
        "S=$(cat VERSION); B=out/$S; python3 $B",
        "S=$(cat VERSION); B=out/$S; . $B",
        "S=$(cat VERSION); B=out/$S; eval $B",
        "S=$(cat VERSION); PATH=$S/bin; ls",
        "S=$(cat VERSION); PATH=$S/bin:$PATH; ls",
        "S=$(cat VERSION); LD_PRELOAD=$S/a.so; ls",
        "S=$(cat VERSION); NODE_OPTIONS=\"-r $S\"; ls",
        "S=$(cat VERSION); B=x$S; echo $((B + 1))",
        "S=$(cat VERSION); B=x$S; export B; ls",
        "S=$(cat VERSION); B=x$S; declare -x B; ls",
        "S=$(cat VERSION); B=x$S; declare -i B=0; ls",
        "S=$(cat VERSION); B=x$S; declare -x \"B+=0\"; ls",
        "S=$(cat VERSION); B=x$S; eval \"ls $B\"",
        "S=$(cat VERSION); B=\"$(bash $S)\"; ls $B",
        "S=$(cat VERSION); B=`bash $S`; ls $B",
        "S=$(cat VERSION); B=out/$S python3 run.py",
        "S=$(cat VERSION); B=out/$S; C=$B; $C",
        "for f in a b; do $B; S=$(cat $f); B=out/$S; done",
    ] {
        let (action, reason) = decision(&controls, command);
        assert_eq!((&*action, &*reason), ("block", FAILED), "{command}");
    }
}

/// Every program that expands the second name joins the receivers, so the
/// owner that judges its arguments still sees it.
#[test]
fn a_program_behind_a_second_name_is_a_receiver() {
    for command in [
        "S=$(cat id); B=x$S; gh pr view $B",
        "S=$(cat id); S=$S; B=$S; gh pr view $B",
        "S=$(cat id); B=x$S; C=$B-y; gh pr view $C",
        "S=$(cat id); B=x$S; for t in $B; do gh pr view $t; done",
        "S=$(cat id); for i in a b; do gh pr view $B; B=x$S; done",
        "S=$(cat id); for t in $S; do B=x$t; gh pr view $B; done",
    ] {
        let read = reviewable_substitutions(command).unwrap_or_else(|| panic!("{command}"));
        assert!(read.receivers.contains("gh"), "{command}");
    }
    let off = controls(github("disabled", None), false);
    let command = "S=$(cat id); B=x$S; gh pr view $B";
    assert_eq!(decision(&off, command).0, "block");
}

/// Review: a brace group hid the `export` in front of the name, and a setting
/// beside the copy was followed as though it held the value too.
#[test]
fn a_group_hides_no_export_and_a_neighbor_is_no_copy() {
    let controls = controls(github("enabled", None), false);
    for command in [
        "S=$(cat VERSION); { export B=x$S; }; gh pr view 1",
        "S=$(cat VERSION); { B=x$S; export B; }; ls",
        "S=$(cat VERSION); { B=x$S; $B; }",
        "S=$(cat VERSION); set -a; B=x$S; ls",
        "S=$(cat VERSION); set -o allexport; B=x$S; ls",
    ] {
        assert_eq!(decision(&controls, command).0, "block", "{command}");
    }
    let followed = std::collections::BTreeSet::from(["S".to_owned()]);
    let pieces = ["B=out/$S C=5".to_owned(), "{ D=x$B".to_owned()];
    let names = super::with_copies(&pieces, &followed).expect("nothing is exported");
    assert_eq!(names.iter().collect::<Vec<_>>(), ["B", "D", "S"]);
}
