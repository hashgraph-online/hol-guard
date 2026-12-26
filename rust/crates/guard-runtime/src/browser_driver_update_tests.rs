use chrono::{DateTime, Utc};
use serde_json::{json, Value};

use super::*;

fn at(text: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(text)
        .unwrap()
        .with_timezone(&Utc)
}

fn document(entries: &[(&str, &str, &str)]) -> Value {
    let mut versions = serde_json::Map::new();
    let mut time = serde_json::Map::new();
    for (version, published, publisher) in entries {
        versions.insert(
            (*version).to_owned(),
            json!({
                "_npmUser": {"name": publisher},
                "dist": {"integrity": format!("sha512-{version}")},
            }),
        );
        time.insert((*version).to_owned(), json!(published));
    }
    json!({"versions": versions, "time": time})
}

fn checked(entries: &[(&str, &str, &str)], now: &str) -> UpdateCheck {
    let document = document(entries);
    check("1.0.0", &releases(document.as_object().unwrap()), at(now))
}

#[test]
fn a_version_past_the_cool_down_from_the_same_publisher_is_available() {
    let answer = checked(
        &[
            ("1.0.0", "2026-01-01T00:00:00Z", "maintainer"),
            ("1.1.0", "2026-02-01T00:00:00Z", "maintainer"),
        ],
        "2026-02-08T00:00:00Z",
    );
    assert_eq!(
        answer,
        UpdateCheck::Available {
            version: "1.1.0".to_owned(),
            integrity: "sha512-1.1.0".to_owned(),
            same_publisher: Some(true),
        }
    );
    assert_eq!(answer.to_json()["state"], "available");
}

#[test]
fn a_version_younger_than_the_cool_down_is_not_offered() {
    let answer = checked(
        &[
            ("1.0.0", "2026-01-01T00:00:00Z", "maintainer"),
            ("1.1.0", "2026-02-01T00:00:00Z", "maintainer"),
        ],
        "2026-02-07T23:59:59Z",
    );
    assert_eq!(
        answer,
        UpdateCheck::Waiting {
            version: "1.1.0".to_owned(),
            offered_after: at("2026-02-08T00:00:00Z"),
        }
    );
    assert_eq!(answer.to_json()["state"], "waiting");
}

#[test]
fn an_older_version_is_offered_while_the_newest_waits() {
    let answer = checked(
        &[
            ("1.0.0", "2026-01-01T00:00:00Z", "maintainer"),
            ("1.1.0", "2026-01-10T00:00:00Z", "maintainer"),
            ("1.2.0", "2026-02-01T00:00:00Z", "maintainer"),
        ],
        "2026-02-03T00:00:00Z",
    );
    assert!(matches!(answer, UpdateCheck::Available { ref version, .. } if version == "1.1.0"));
}

#[test]
fn a_publisher_change_is_never_offered_in_one_click() {
    let answer = checked(
        &[
            ("1.0.0", "2026-01-01T00:00:00Z", "maintainer"),
            ("1.1.0", "2026-02-01T00:00:00Z", "newcomer"),
        ],
        "2026-03-01T00:00:00Z",
    );
    assert!(matches!(
        answer,
        UpdateCheck::Available {
            same_publisher: Some(false),
            ..
        }
    ));
    assert_eq!(answer.to_json()["state"], "publisher_changed");
    let unknown = checked(
        &[("1.1.0", "2026-02-01T00:00:00Z", "maintainer")],
        "2026-03-01T00:00:00Z",
    );
    assert!(matches!(
        unknown,
        UpdateCheck::Available {
            same_publisher: None,
            ..
        }
    ));
    assert_eq!(unknown.to_json()["state"], "publisher_unknown");
}

#[test]
fn pre_releases_and_older_versions_are_never_offered() {
    let answer = checked(
        &[
            ("0.9.0", "2026-01-01T00:00:00Z", "maintainer"),
            ("1.0.0", "2026-01-01T00:00:00Z", "maintainer"),
            ("2.0.0-beta.1", "2026-01-02T00:00:00Z", "maintainer"),
        ],
        "2026-03-01T00:00:00Z",
    );
    assert_eq!(answer, UpdateCheck::Current);
    assert_eq!(stable("1.2"), None);
    assert_eq!(stable("1.2.3.4"), None);
    assert_eq!(stable("1.10.0"), Some([1, 10, 0]));
    assert_eq!(stable("999999999.0.0"), Some([999_999_999, 0, 0]));
    for refused in ["01.2.3", "1.02.3", "1.2.00", "1234567890.0.0"] {
        assert_eq!(stable(refused), None, "{refused}");
    }
}

#[test]
fn a_version_without_a_publish_time_or_integrity_is_not_offered() {
    let mut document = document(&[
        ("1.0.0", "2026-01-01T00:00:00Z", "maintainer"),
        ("1.1.0", "2026-01-02T00:00:00Z", "maintainer"),
    ]);
    document["versions"]["1.1.0"]["dist"] = json!({});
    let answer = check(
        "1.0.0",
        &releases(document.as_object().unwrap()),
        at("2026-03-01T00:00:00Z"),
    );
    assert_eq!(answer, UpdateCheck::Current);
}

#[test]
fn an_exact_version_may_be_a_pre_release_but_never_a_range_or_a_tag() {
    for exact in [
        "1.2.3",
        "1.2.3-alpha.1",
        "1.2.3-alpha-2026-01-02",
        "1.2.3+build.7",
    ] {
        assert!(exact_version(exact), "{exact}");
    }
    for loose in [
        "latest",
        "^1.2.3",
        "~1.2.3",
        "1.2",
        "1.x",
        "1.2.3-",
        "1.2.3 - 2.0.0",
        "",
    ] {
        assert!(!exact_version(loose), "{loose}");
    }
}
