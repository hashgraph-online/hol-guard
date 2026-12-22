#![cfg(unix)]

use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use super::tests::{decide, guard_home};
use crate::pretool::workspace_contained_tests::{host, workspace, CONTAINED};
use crate::restricted_pytest::test_bounds::limited;

const COMMAND: &str = "python3 tool.py ~/data.csv";

fn same_as_off(ws: &Path, name: &str, on: &Path) {
    let off = guard_home(&format!("{name}-off"), &[]);
    let before = decide("omp", COMMAND, ws, &off);
    let after = decide("omp", COMMAND, ws, on);
    assert_eq!(before.minimum_action, "review", "{name}");
    assert_eq!(after.reason_code, before.reason_code, "{name}");
    assert_eq!(after.minimum_action, before.minimum_action, "{name}");
    assert_eq!(after.reason, before.reason, "{name}");
}

fn files(folder: &Path, count: usize) {
    std::fs::create_dir_all(folder).unwrap();
    for index in 0..count {
        std::fs::write(folder.join(format!("row_{index}.txt")), "x").unwrap();
    }
}

#[test]
fn a_folder_over_the_search_limit_keeps_the_decision_it_has_with_entry_off() {
    let ws = workspace("fit-over", true);
    let on = guard_home("fit-over-on", &["omp"]);
    files(&ws.join("rows"), 400);
    limited(300, || same_as_off(&ws, "fit-over", &on));
}

#[test]
fn a_folder_just_under_the_search_limit_enters_the_box() {
    let ws = workspace("fit-under", true);
    let on = guard_home("fit-under-on", &["omp"]);
    files(&ws.join("rows"), 250);
    let decision = limited(300, || decide("omp", COMMAND, &ws, &on));
    if host() {
        assert_eq!(decision.reason_code, CONTAINED);
    }
}

#[test]
fn a_folder_the_launch_would_refuse_keeps_the_decision() {
    let on = guard_home("fit-causes-on", &["omp"]);

    let names = workspace("fit-names", true);
    for index in 0..300 {
        std::fs::write(names.join(format!("part{index}-token.txt")), "x").unwrap();
    }
    same_as_off(&names, "fit-names", &on);

    let linked = workspace("fit-linked", true);
    let outside = linked.with_extension("outside");
    let _ = std::fs::remove_file(&outside);
    std::fs::write(linked.join(".env"), "A=1\n").unwrap();
    std::fs::hard_link(linked.join(".env"), &outside).unwrap();
    same_as_off(&linked, "fit-linked", &on);
    std::fs::remove_file(outside).unwrap();

    let closed = workspace("fit-closed", true);
    let folder = closed.join("closed");
    let _ = std::fs::create_dir(&folder);
    std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o000)).unwrap();
    // A root user lists it anyway, so there is no refusal to foresee.
    if std::fs::read_dir(&folder).is_err() {
        same_as_off(&closed, "fit-closed", &on);
    }
    std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o700)).unwrap();
}

#[test]
fn a_refused_launch_keeps_the_decision_on_the_retry() {
    let ws = workspace("fit-refused", true);
    let on = guard_home("fit-refused-on", &["omp"]);
    if host() {
        assert_eq!(decide("omp", COMMAND, &ws, &on).reason_code, CONTAINED);
    }
    assert!(crate::contained_box_fit::record_refusal(&on, &ws));
    same_as_off(&ws, "fit-refused", &on);
}
