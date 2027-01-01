use std::cell::RefCell;
use std::sync::Barrier;

use super::*;

fn failed(name: &str) -> Failure {
    Failure::new("step_failed", name)
}

/// Which steps fail, the failure reported, and what was undone.
fn outcome(fails: [bool; 3]) -> (Option<String>, Vec<&'static str>) {
    let undone = RefCell::new(Vec::new());
    let step = |at: usize, name: &str| if fails[at] { Err(failed(name)) } else { Ok(at) };
    let result = side_by_side(
        || step(0, "profile"),
        || step(1, "note"),
        || step(2, "copy"),
        |_| undone.borrow_mut().push("note"),
        |_| undone.borrow_mut().push("copy"),
    );
    (
        result.err().map(|failure| failure.message),
        undone.into_inner(),
    )
}

#[test]
fn a_run_that_cannot_start_leaves_nothing_behind() {
    let said = |name: &str| Some(name.to_owned());
    assert_eq!(outcome([false, false, false]), (None, vec![]));
    assert_eq!(
        outcome([true, false, false]),
        (said("profile"), vec!["note", "copy"])
    );
    assert_eq!(outcome([false, true, false]), (said("note"), vec!["copy"]));
    assert_eq!(outcome([false, false, true]), (said("copy"), vec!["note"]));
}

#[test]
fn the_first_failure_in_order_is_reported() {
    assert_eq!(outcome([true, true, true]).0.as_deref(), Some("profile"));
    assert_eq!(outcome([false, true, true]).0.as_deref(), Some("note"));
}

#[test]
fn the_steps_run_at_the_same_time() {
    // Each step waits for the other two, so one after another never ends.
    let together = Barrier::new(3);
    let wait = || {
        together.wait();
        Ok(())
    };
    assert!(side_by_side(wait, wait, wait, |()| (), |()| ()).is_ok());
}

#[test]
fn a_step_that_panics_stops_the_run() {
    let discarded = RefCell::new(false);
    let result = side_by_side(
        || Ok(()),
        || -> Outcome<()> { panic!("an invented fault") },
        || Ok(()),
        |()| (),
        |()| *discarded.borrow_mut() = true,
    );
    assert_eq!(result.err().unwrap().reason, SANDBOX_UNAVAILABLE);
    assert!(discarded.into_inner());
}
