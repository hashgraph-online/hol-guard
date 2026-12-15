use std::path::Path;

use chrono::{DateTime, Utc};
use guard_command::egress_caller::EgressPolicy;
use guard_command::restricted_archive::RestrictedArchiveDownload;
use guard_contracts::{EgressNeedV1, EgressOutcomeV1, EgressSuppliedV1};
use serde_json::{json, Map, Value};

use super::*;
use crate::browser_driver_connect::DRIVERS;

fn at(text: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(text)
        .unwrap()
        .with_timezone(&Utc)
}

/// A registry document holding the shipped version and `entries`, each
/// `(version, published, publisher, integrity)`.
fn document(driver: &Driver, entries: &[(&str, &str, &str, Option<&str>)]) -> Map<String, Value> {
    let mut versions = Map::new();
    let mut time = Map::new();
    let shipped = (
        driver.version(),
        "2026-01-01T00:00:00Z",
        "maintainer",
        Some("sha512-shipped"),
    );
    for (version, published, publisher, integrity) in std::iter::once(&shipped).chain(entries) {
        let dist = match integrity {
            Some(integrity) => json!({"integrity": integrity}),
            None => json!({"shasum": "0000"}),
        };
        versions.insert(
            (*version).to_owned(),
            json!({"_npmUser": {"name": publisher}, "dist": dist}),
        );
        time.insert((*version).to_owned(), json!(published));
    }
    json!({"versions": versions, "time": time})
        .as_object()
        .cloned()
        .unwrap()
}

fn code(result: Result<Pin, Failure>) -> &'static str {
    result.unwrap_err().code
}

#[test]
fn the_shipped_version_needs_no_registry_read() {
    let driver = &DRIVERS[0];
    let no_registry: Registry<'_> = &|_| panic!("the shipped pin read the registry");
    let pin = requested(driver.id, Some(driver.version()), no_registry)
        .unwrap()
        .unwrap();
    assert_eq!(pin, Pin::shipped(driver));
    assert!(pin.is_shipped(driver));
    assert!(pin.warnings(at("2026-06-01T00:00:00Z")).is_empty());
    assert_eq!(requested(driver.id, None, no_registry).unwrap(), None);
}

#[test]
fn a_hand_pinned_version_records_its_own_integrity() {
    let driver = &DRIVERS[0];
    let document = document(
        driver,
        &[(
            "99.1.0",
            "2026-03-01T00:00:00Z",
            "maintainer",
            Some("sha512-chosen"),
        )],
    );
    let pin = from_document(driver, "99.1.0", &document).unwrap();
    assert_eq!(pin.integrity, "sha512-chosen");
    assert_eq!(pin.same_publisher, Some(true));
    assert!(!pin.is_shipped(driver));
    let card = pin.to_json(driver, at("2026-06-01T00:00:00Z"));
    assert_eq!(card["version"], "99.1.0");
    assert_eq!(card["shipped"], false);
    assert_eq!(card["warnings"], json!([]));
}

#[test]
fn a_version_younger_than_the_cool_down_carries_a_warning() {
    let driver = &DRIVERS[0];
    let document = document(
        driver,
        &[(
            "99.1.0",
            "2026-03-01T00:00:00Z",
            "maintainer",
            Some("sha512-chosen"),
        )],
    );
    let pin = from_document(driver, "99.1.0", &document).unwrap();
    let warnings = pin.warnings(at("2026-03-07T23:59:59Z"));
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert!(warnings[0].contains("less than 7 days"), "{warnings:?}");
    assert!(pin.warnings(at("2026-03-08T00:00:00Z")).is_empty());
}

#[test]
fn a_publisher_change_carries_a_warning() {
    let driver = &DRIVERS[0];
    let document = document(
        driver,
        &[(
            "99.1.0",
            "2026-03-01T00:00:00Z",
            "someone-else",
            Some("sha512-chosen"),
        )],
    );
    let pin = from_document(driver, "99.1.0", &document).unwrap();
    assert_eq!(pin.same_publisher, Some(false));
    let warnings = pin.warnings(at("2026-06-01T00:00:00Z"));
    assert!(
        warnings[0].contains("different npm account"),
        "{warnings:?}"
    );
}

#[test]
fn only_a_published_stable_version_with_integrity_can_be_pinned() {
    let driver = &DRIVERS[0];
    let document = document(
        driver,
        &[
            ("99.1.0", "2026-03-01T00:00:00Z", "maintainer", None),
            (
                "99.2.0-beta.1",
                "2026-03-01T00:00:00Z",
                "maintainer",
                Some("sha512-beta"),
            ),
        ],
    );
    for version in ["latest", "^1.2.3", "1.2", "99.2.0-beta.1", "1.2.3/../x"] {
        assert_eq!(
            code(from_document(driver, version, &document)),
            "version_invalid",
            "{version}"
        );
    }
    assert_eq!(
        code(from_document(driver, "99.9.9", &document)),
        "version_unknown"
    );
    assert_eq!(
        code(from_document(driver, "99.1.0", &document)),
        "version_unverifiable"
    );
}

#[test]
fn an_unreadable_registry_refuses_a_hand_pin() {
    let driver = &DRIVERS[0];
    let failure = requested(driver.id, Some("99.1.0"), &|_| None).unwrap_err();
    assert_eq!(failure.code, "registry_unavailable");
}

#[test]
fn a_version_that_cannot_be_pinned_is_refused_without_a_registry_read() {
    let reads = std::cell::Cell::new(0);
    let registry = |_: &Driver| {
        reads.set(reads.get() + 1);
        None
    };
    for version in ["latest", "^1.2.3", "1.2", "1.2.3-beta.1", "01.2.3"] {
        assert_eq!(
            code(
                requested(DRIVERS[0].id, Some(version), &registry)
                    .map(|pin| pin.expect("a named version"))
            ),
            "version_invalid",
            "{version}"
        );
    }
    assert_eq!(reads.get(), 0);
}

/// A caller that answers every exchange with the next canned outcome.
struct Canned {
    outcomes: Vec<EgressOutcomeV1>,
    asked: Vec<EgressNeedV1>,
    supplied: Vec<EgressSuppliedV1>,
}

impl Canned {
    fn new(outcomes: Vec<EgressOutcomeV1>) -> Self {
        Self {
            outcomes,
            asked: Vec::new(),
            supplied: Vec::new(),
        }
    }
}

impl CallerEgress for Canned {
    fn spool_dir(&self) -> &Path {
        Path::new("")
    }

    fn fulfil(&mut self, needs: &[EgressNeedV1]) -> Result<(), &'static str> {
        for need in needs {
            self.asked.push(need.clone());
            self.supplied.push(EgressSuppliedV1 {
                class: need.class.clone(),
                method: need.method.clone(),
                url: need.url.clone(),
                body_sha256: need.body_sha256.clone(),
                occurrence: need.occurrence,
                outcome: self.outcomes.remove(0),
            });
        }
        Ok(())
    }

    fn supplied(&self) -> &[EgressSuppliedV1] {
        &self.supplied
    }

    fn claim_archives(
        &mut self,
        _descriptors: Option<&Value>,
    ) -> Result<Vec<RestrictedArchiveDownload>, &'static str> {
        Err("no archive is downloaded")
    }
}

fn response(status: u16, body: &str) -> EgressOutcomeV1 {
    EgressOutcomeV1::Response {
        status,
        headers: std::collections::BTreeMap::new(),
        body: Some(body.to_owned()),
        body_file: None,
    }
}

#[test]
fn the_registry_read_is_performed_by_the_caller_and_answered() {
    let driver = &DRIVERS[0];
    let published = document(driver, &[]);
    let body = Value::Object(published.clone()).to_string();
    let mut caller = Canned::new(vec![response(200, &body)]);
    assert_eq!(
        registry_document_through(driver, &mut caller),
        Some(published.clone())
    );
    assert_eq!(caller.asked.len(), 1);
    assert_eq!(caller.asked[0].method, "GET");
    assert_eq!(
        caller.asked[0].url,
        "https://registry.npmjs.org/@playwright%2fmcp"
    );
    // A gateway error is retried through the same caller.
    let mut busy = Canned::new(vec![
        response(503, ""),
        response(503, ""),
        response(200, &body),
    ]);
    assert_eq!(
        registry_document_through(driver, &mut busy),
        Some(published)
    );
    assert_eq!(busy.asked.len(), 3);
}

#[test]
fn a_network_policy_that_refuses_the_registry_leaves_it_unread() {
    struct NoPublicRegistry;
    impl EgressPolicy for NoPublicRegistry {
        fn validate(&self, _url: &str) -> Result<(), String> {
            Err("managed_public_registry_disabled".to_owned())
        }
    }
    let driver = &DRIVERS[0];
    let mut refused = CallerEgressFulfilment::new(&NoPublicRegistry);
    assert_eq!(registry_document_through(driver, &mut refused), None);
    let mut unreadable = CallerEgressFulfilment::refusing("managed_policy_unreadable");
    assert_eq!(registry_document_through(driver, &mut unreadable), None);
    // A caller that cannot answer leaves nothing behind for the next read.
    let mut later = Canned::new(vec![response(200, "{}")]);
    assert!(registry_document_through(driver, &mut later).is_some());
}
