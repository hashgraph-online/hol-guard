use std::cell::Cell;

use super::*;

#[test]
fn a_home_with_no_writer_ends_the_watch_without_draining() {
    let home = tempfile::tempdir().unwrap();
    let drained = Cell::new(0);
    assert!(!look(
        home.path(),
        |_| true,
        |_, _| drained.set(drained.get() + 1)
    ));
    assert_eq!(drained.get(), 0);
}

#[test]
fn a_busy_slot_keeps_the_watch_and_leaves_the_run_for_the_next_look() {
    let home = tempfile::tempdir().unwrap();
    let drained = Cell::new(0);
    let kept = super::super::while_slot_busy(home.path(), || {
        look(home.path(), |_| true, |_, _| drained.set(drained.get() + 1))
    });
    assert!(kept);
    assert_eq!(drained.get(), 0);
}

#[test]
fn a_live_writer_drains_only_when_a_run_is_due() {
    let home = tempfile::tempdir().unwrap();
    super::super::with_writer(&canonical_home(home.path()), "test", |_| ()).unwrap();
    let drained = Cell::new(0);
    assert!(look(
        home.path(),
        |_| false,
        |_, _| drained.set(drained.get() + 1)
    ));
    assert_eq!(drained.get(), 0);
    assert!(look(
        home.path(),
        |_| true,
        |_, _| drained.set(drained.get() + 1)
    ));
    assert_eq!(drained.get(), 1);
}
