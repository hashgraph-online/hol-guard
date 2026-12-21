use time::{Duration, OffsetDateTime};

use super::*;
use crate::registry_verdict::{Decision, HoldReason, Integrity, Packages, DEFAULT_MIN_RELEASE_AGE};

const BYTES: &[u8] = b"synthetic tarball bytes";

fn widget() -> Artifact {
    Artifact {
        ecosystem: Ecosystem::Npm,
        name: "example-widget".into(),
        version: "2.1.0".into(),
    }
}

fn aged(published: i64, created: i64, integrity: Option<String>) -> Aged {
    Aged {
        published,
        created,
        integrity,
    }
}

fn packages_knowing(aged: Option<Aged>) -> Packages {
    let packages = Packages::new(DEFAULT_MIN_RELEASE_AGE);
    packages.learn_age(widget(), aged);
    packages
}

fn days_ago(now: OffsetDateTime, days: i64) -> i64 {
    (now - Duration::days(days)).unix_timestamp()
}

#[test]
fn a_package_document_names_the_times_and_the_integrity() {
    let body = br#"{"name":"example-widget",
        "time":{"created":"2020-01-02T03:04:05.678Z","modified":"2024-01-01T00:00:00.000Z",
                "2.1.0":"2021-06-07T08:09:10.111Z"},
        "versions":{"2.1.0":{"dist":{"integrity":"sha512-abc"}}}}"#;
    let aged = packument_age(body, "2.1.0").expect("aged");
    assert_eq!(aged.created, 1_577_934_245);
    assert_eq!(aged.published, 1_623_053_350);
    assert_eq!(aged.integrity.as_deref(), Some("sha512-abc"));
}

#[test]
fn a_document_that_does_not_say_reads_as_nothing() {
    for body in [
        &b"not json"[..],
        br#"{"time":{"created":"2020-01-02T03:04:05Z"}}"#,
        br#"{"time":{"2.1.0":"2021-06-07T08:09:10Z"}}"#,
        br#"{"time":{"created":"yesterday","2.1.0":"2021-06-07T08:09:10Z"}}"#,
        br#"{"time":{"created":"2020-13-02T03:04:05Z","2.1.0":"2021-06-07T08:09:10Z"}}"#,
        br#"{"time":{"created":"2020-01-02T03:04:05+02:00","2.1.0":"2021-06-07T08:09:10Z"}}"#,
    ] {
        assert_eq!(packument_age(body, "2.1.0"), None);
    }
}

#[test]
fn an_unpinned_release_the_registry_dates_as_old_is_still_held_without_a_verdict() {
    let now = OffsetDateTime::now_utc();
    let integrity = Integrity::of(BYTES);
    let packages = packages_knowing(Some(aged(
        days_ago(now, 30),
        days_ago(now, 400),
        Some(integrity.sha512.clone()),
    )));
    assert_eq!(
        packages.decide(PUBLIC_NPM, &widget(), &integrity, now),
        Decision::Held(HoldReason::Unknown)
    );
}

#[test]
fn an_unpinned_release_with_no_dated_metadata_is_still_held_as_unknown() {
    let now = OffsetDateTime::now_utc();
    for packages in [
        Packages::new(DEFAULT_MIN_RELEASE_AGE),
        packages_knowing(None),
    ] {
        assert_eq!(
            packages.decide(PUBLIC_NPM, &widget(), &Integrity::of(BYTES), now),
            Decision::Held(HoldReason::Unknown)
        );
    }
}

#[test]
fn a_release_younger_than_the_minimum_age_is_held_as_young() {
    let now = OffsetDateTime::now_utc();
    let integrity = Integrity::of(BYTES);
    let packages = packages_knowing(Some(aged(
        days_ago(now, 1),
        days_ago(now, 400),
        Some(integrity.sha512.clone()),
    )));
    assert_eq!(
        packages.decide(PUBLIC_NPM, &widget(), &integrity, now),
        Decision::Held(HoldReason::Young)
    );
}

#[test]
fn a_new_package_name_is_held_even_when_its_first_version_is_old_enough() {
    let now = OffsetDateTime::now_utc();
    let integrity = Integrity::of(BYTES);
    let packages = packages_knowing(Some(aged(
        days_ago(now, 10),
        days_ago(now, 1),
        Some(integrity.sha512.clone()),
    )));
    // The version predates its package, which a real document never says, so
    // the package's own age decides, and the hold says it is the package.
    assert_eq!(
        packages.decide(PUBLIC_NPM, &widget(), &integrity, now),
        Decision::Held(HoldReason::YoungPackage)
    );
}

#[test]
fn a_date_is_shown_only_from_a_trusted_host_and_for_the_bytes_it_lists() {
    let now = OffsetDateTime::now_utc();
    let integrity = Integrity::of(BYTES);
    let packages = packages_knowing(Some(aged(
        days_ago(now, 1),
        days_ago(now, 400),
        Some(integrity.sha512.clone()),
    )));
    assert!(packages
        .published(PUBLIC_NPM, &widget(), &integrity)
        .is_some());
    assert_eq!(
        packages.published("mirror.example.test", &widget(), &integrity),
        None
    );
    assert_eq!(
        packages.published(PUBLIC_NPM, &widget(), &Integrity::of(b"other bytes")),
        None
    );
}

#[test]
fn bytes_other_than_the_registry_lists_are_held_as_different() {
    let now = OffsetDateTime::now_utc();
    let listed = Integrity::of(b"what the registry lists");
    let packages = packages_knowing(Some(aged(
        days_ago(now, 30),
        days_ago(now, 400),
        Some(listed.sha512),
    )));
    assert_eq!(
        packages.decide(PUBLIC_NPM, &widget(), &Integrity::of(BYTES), now),
        Decision::Held(HoldReason::Different)
    );
}

#[test]
fn a_document_that_lists_no_integrity_releases_nothing() {
    let now = OffsetDateTime::now_utc();
    let packages = packages_knowing(Some(aged(days_ago(now, 30), days_ago(now, 400), None)));
    assert_eq!(
        packages.decide(PUBLIC_NPM, &widget(), &Integrity::of(BYTES), now),
        Decision::Held(HoldReason::Unknown)
    );
}

#[test]
fn metadata_from_a_host_that_is_not_trusted_releases_nothing() {
    let now = OffsetDateTime::now_utc();
    let integrity = Integrity::of(BYTES);
    let packages = packages_knowing(Some(aged(
        days_ago(now, 30),
        days_ago(now, 400),
        Some(integrity.sha512.clone()),
    )));
    assert_eq!(
        packages.decide("mirror.example.test", &widget(), &integrity, now),
        Decision::Held(HoldReason::Unknown)
    );
}

#[test]
fn a_pin_and_a_bad_verdict_still_decide_ahead_of_the_metadata() {
    let now = OffsetDateTime::now_utc();
    let integrity = Integrity::of(BYTES);
    let mut packages = Packages::new(DEFAULT_MIN_RELEASE_AGE);
    packages.learn_age(
        widget(),
        Some(aged(
            days_ago(now, 30),
            days_ago(now, 400),
            Some(integrity.sha512.clone()),
        )),
    );
    packages.pin(widget(), Integrity::of(b"other bytes").sha512);
    assert!(matches!(
        packages.decide(PUBLIC_NPM, &widget(), &integrity, now),
        Decision::Blocked(_)
    ));
}

#[test]
fn a_lookup_is_made_once_per_artifact_and_only_for_a_trusted_host() {
    let mut ages = Ages::default();
    assert!(!ages.claim("mirror.example.test", &widget()));
    ages.trust("mirror.example.test");
    assert!(ages.claim("mirror.example.test", &widget()));
    assert!(!ages.claim(PUBLIC_NPM, &widget()), "already reserved");
    ages.learn(widget(), None);
    assert!(
        !ages.claim(PUBLIC_NPM, &widget()),
        "asked once, learned or not"
    );
    let python = Artifact {
        ecosystem: Ecosystem::PyPi,
        ..widget()
    };
    assert!(!Ages::default().claim(PUBLIC_NPM, &python));
}

#[test]
fn downloads_at_once_reserve_one_lookup() {
    let ages = std::sync::Arc::new(Ages::default());
    let winners: usize = (0..8)
        .map(|_| {
            let ages = std::sync::Arc::clone(&ages);
            std::thread::spawn(move || ages.claim(PUBLIC_NPM, &widget()))
        })
        .collect::<Vec<_>>()
        .into_iter()
        .map(|worker| usize::from(worker.join().unwrap()))
        .sum();
    assert_eq!(winners, 1);
}

#[test]
fn a_failed_second_lookup_cannot_erase_a_known_age() {
    let ages = Ages::default();
    assert!(ages.claim(PUBLIC_NPM, &widget()));
    ages.learn(widget(), Some(aged(1, 1, None)));
    ages.learn(widget(), None);
    assert_eq!(ages.get(PUBLIC_NPM, &widget()), Some(aged(1, 1, None)));
}

#[test]
fn a_download_waits_for_the_lookup_another_is_making() {
    let ages = std::sync::Arc::new(Ages::default());
    assert!(ages.claim(PUBLIC_NPM, &widget()));
    let waiter = {
        let ages = std::sync::Arc::clone(&ages);
        std::thread::spawn(move || {
            ages.wait(&widget());
            ages.get(PUBLIC_NPM, &widget())
        })
    };
    std::thread::sleep(std::time::Duration::from_millis(50));
    ages.learn(widget(), Some(aged(5, 5, None)));
    assert_eq!(waiter.join().unwrap(), Some(aged(5, 5, None)));
}

#[test]
fn a_timestamp_is_read_whole_or_not_at_all() {
    assert!(unix_seconds("2020-01-01T00:00:00Z").is_some());
    assert_eq!(
        unix_seconds("2020-01-01T00:00:00.123Z"),
        unix_seconds("2020-01-01T00:00:00Z")
    );
    assert_eq!(unix_seconds("2020-01-01T00:00:00.not-a-fractionZ"), None);
    assert_eq!(unix_seconds("2020-01-01T00:00:00.Z"), None);
    assert_eq!(unix_seconds("2020-01-01T00:00:00.12.3Z"), None);
}
