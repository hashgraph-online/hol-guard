//! Writes checked against what a locked operation read.

use super::super::{SecretCache, Seen};
use super::{value, Center, Watch, UNAVAILABLE};
use std::cell::Cell;
use std::time::{Duration, Instant};

#[test]
fn a_read_outside_the_operation_does_not_move_its_write_check() {
    // The other process's notice never arrives: separate centers.
    let mut resident = SecretCache::new(Watch::on(&Center::default()));
    let now = Instant::now();
    let mut operation = Seen::new();
    assert_eq!(
        resident.read_in(Some(&mut operation), "account", 64, now, || value(
            "claims: one"
        )),
        value("claims: one")
    );
    // A summary read with no lock sees the other process's newer claims
    // after the copy ages out.
    assert_eq!(
        resident.read("account", 64, now + Duration::from_secs(61), || value(
            "claims: one, two"
        )),
        value("claims: one, two")
    );
    let stored = Cell::new(false);
    assert_eq!(
        resident.write_in(
            Some(&mut operation),
            "account",
            "claims: one, three",
            64,
            |_| value("claims: one, two"),
            || {
                stored.set(true);
                Ok(())
            }
        ),
        Err(UNAVAILABLE.to_owned()),
        "the write was built on what the operation read, not on the summary"
    );
    assert!(!stored.get(), "the newer claims were not overwritten");
}

#[test]
fn an_operation_write_checks_only_its_own_reads() {
    let center = Center::default();
    let mut cache = SecretCache::new(Watch::on(&center));
    let now = Instant::now();
    assert_eq!(
        cache.read("account", 64, now, || value("claims: old")),
        value("claims: old")
    );
    let mut operation = Seen::new();
    assert_eq!(
        cache.read_in(Some(&mut operation), "account", 64, now, || value(
            "claims: one"
        )),
        value("claims: old"),
        "the copy is still current"
    );
    let stored = Cell::new(false);
    cache
        .write_in(
            Some(&mut operation),
            "account",
            "claims: one, two",
            64,
            |_| value("claims: old"),
            || {
                stored.set(true);
                Ok(())
            },
        )
        .expect("the operation read the current value");
    assert!(stored.get());
    assert_eq!(
        operation.get(&("account".to_owned(), 64)),
        Some(&Some("claims: one, two".to_owned())),
        "the operation's next write is checked against what it stored"
    );
}

#[test]
fn a_write_outside_an_operation_is_checked_against_a_locked_read() {
    // The other process's notice never arrives: separate centers.
    let mut resident = SecretCache::new(Watch::on(&Center::default()));
    let now = Instant::now();
    let mut operation = Seen::new();
    assert_eq!(
        resident.read_in(Some(&mut operation), "account", 64, now, || value(
            "count: 4"
        )),
        value("count: 4")
    );
    drop(operation);
    let stored = Cell::new(false);
    assert_eq!(
        resident.write(
            "account",
            "count: 5",
            64,
            |_| value("count: 9"),
            || {
                stored.set(true);
                Ok(())
            }
        ),
        Err(UNAVAILABLE.to_owned()),
        "a counter advanced elsewhere is never written back lower"
    );
    assert!(!stored.get());
}

#[test]
fn a_write_outside_an_operation_is_checked_against_an_operation_store() {
    let mut resident = SecretCache::new(Watch::on(&Center::default()));
    let now = Instant::now();
    let mut operation = Seen::new();
    assert_eq!(
        resident.read_in(Some(&mut operation), "account", 64, now, || value(
            "count: 4"
        )),
        value("count: 4")
    );
    resident
        .write_in(
            Some(&mut operation),
            "account",
            "count: 5",
            64,
            |_| value("count: 4"),
            || Ok(()),
        )
        .expect("the operation read the current value");
    drop(operation);
    assert_eq!(
        resident.write("account", "count: 6", 64, |_| value("count: 9"), || Ok(())),
        Err(UNAVAILABLE.to_owned())
    );
}

#[cfg(target_os = "macos")]
#[test]
fn a_nested_operation_keeps_the_outer_record() {
    use super::super::platform::OPERATION;
    super::super::within_operation(|| {
        OPERATION.with(|record| {
            record
                .borrow_mut()
                .as_mut()
                .expect("the outer operation started a record")
                .insert(("account".to_owned(), 64), None);
        });
        super::super::within_operation(|| ());
        OPERATION.with(|record| {
            assert!(
                record
                    .borrow()
                    .as_ref()
                    .is_some_and(|seen| seen.contains_key(&("account".to_owned(), 64))),
                "the nested call joined the outer operation and left it running"
            );
        });
    });
    OPERATION.with(|record| assert!(record.borrow().is_none(), "the outer call ended it"));
}
