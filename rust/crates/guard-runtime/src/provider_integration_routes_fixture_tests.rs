//! The Integrations list and detail mark the loopback test provider so nobody mistakes it for a
//! real integration (BP-T179).

use super::*;

const FIXTURE_ID: &str = "provider.fixture-shield";

fn with_fixture_provider() -> Fixture {
    let mut fixture = Fixture::new();
    let mut test_provider = provider();
    test_provider.id = FIXTURE_ID.to_owned();
    fixture.providers.push(test_provider);
    fixture
}

#[test]
fn the_list_marks_only_the_fixture_provider() {
    let mut fixture = with_fixture_provider();
    let list = fixture.call("GET", PREFIX, Value::Null);
    assert_eq!(list.status, 200, "{}", list.body);
    let rows = list.body["providers"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    for row in rows {
        let expected = row["id"] == FIXTURE_ID;
        assert_eq!(row["fixture"], json!(expected), "{row}");
    }
}

#[test]
fn the_detail_marks_the_fixture_provider_and_not_a_shipped_one() {
    let mut fixture = with_fixture_provider();
    let marked = fixture.call("GET", &format!("{PREFIX}/{FIXTURE_ID}"), Value::Null);
    assert_eq!(marked.status, 200, "{}", marked.body);
    let parsed: ProviderDetailV1 = serde_json::from_value(marked.body).unwrap();
    assert!(parsed.summary.fixture);

    let shipped = fixture.call("GET", &path(""), Value::Null);
    let parsed: ProviderDetailV1 = serde_json::from_value(shipped.body).unwrap();
    assert!(!parsed.summary.fixture);
}

#[test]
fn a_summary_without_the_field_reads_as_not_a_fixture() {
    let row = json!({
        "id": SHIELD,
        "name": "ExampleShield",
        "summary": "Checks sites.",
        "verified": false,
        "state": "not_connected",
        "capabilities": ["browser.origin-reputation"],
    });
    let parsed: guard_contracts::ProviderSummaryV1 = serde_json::from_value(row).unwrap();
    assert!(!parsed.fixture);
}
