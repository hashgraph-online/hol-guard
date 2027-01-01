use std::cell::Cell;
use std::sync::Barrier;

use super::*;

fn failed(name: &str) -> Failure {
    Failure::new("step_failed", name)
}

/// The failure reported, and whether the note was removed.
fn outcome(profile_fails: bool, note_fails: bool) -> (Option<String>, bool) {
    let forgotten = Cell::new(false);
    let step = |fails: bool, name: &str| if fails { Err(failed(name)) } else { Ok(()) };
    let result = side_by_side(
        || step(profile_fails, "profile"),
        || step(note_fails, "note"),
        |()| forgotten.set(true),
    );
    (result.err().map(|failure| failure.message), forgotten.get())
}

#[test]
fn a_run_that_cannot_be_prepared_leaves_no_note() {
    let said = |name: &str| Some(name.to_owned());
    assert_eq!(outcome(false, false), (None, false));
    assert_eq!(outcome(true, false), (said("profile"), true));
    assert_eq!(outcome(false, true), (said("note"), false));
    assert_eq!(outcome(true, true), (said("profile"), false));
}

#[test]
fn the_steps_run_at_the_same_time() {
    // Each step waits for the other, so one after another never ends.
    let together = Barrier::new(2);
    let wait = || {
        together.wait();
        Ok(())
    };
    assert!(side_by_side(wait, wait, |()| ()).is_ok());
}

#[test]
fn a_step_that_panics_stops_the_run() {
    let forgotten = Cell::new(false);
    let fault = || -> Outcome<()> { panic!("an invented fault") };
    let result = side_by_side(fault, || Ok(()), |()| forgotten.set(true));
    assert_eq!(result.err().unwrap().reason, SANDBOX_UNAVAILABLE);
    assert!(forgotten.get());

    let result = side_by_side(|| Ok(()), fault, |()| ());
    assert_eq!(result.err().unwrap().reason, SANDBOX_UNAVAILABLE);
}
