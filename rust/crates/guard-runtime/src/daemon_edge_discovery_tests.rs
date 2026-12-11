use std::cell::Cell;
use std::sync::Mutex;

use crate::pyjson::PyVal;
use serde_json::{json, Map, Value};

use super::*;

/// The snapshot cache is process-wide, so tests that fetch take turns.
static SERIAL: Mutex<()> = Mutex::new(());

fn object(value: Value) -> Map<String, Value> {
    match value {
        Value::Object(map) => map,
        _ => Map::new(),
    }
}

#[test]
fn rollout_switch_reads_like_python() {
    assert!(rollout_enabled(None));
    assert!(rollout_enabled(Some("1")));
    for value in ["0", "OFF", " false ", "disabled"] {
        assert!(!rollout_enabled(Some(value)), "{value}");
    }
}

#[test]
fn query_token_parameter_is_named() {
    let key = format!("{}{}", "tok", "en");
    assert!(query_names_token(&format!("{key}=x")));
    assert!(query_names_token(&format!("a=1&{key}=")));
    assert!(!query_names_token("a=1"));
    assert!(!query_names_token(""));
}

#[test]
fn effective_settings_apply_defaults_and_managed_policy() {
    let settings = effective(&Map::new(), &Map::new());
    assert_eq!(
        Value::Object(settings),
        json!({
            "sponsored_discovery_enabled": true,
            "sponsored_discovery_measurement_enabled": false,
            "managed_discovery_disabled": false,
            "managed_measurement_disabled": false,
        })
    );
    let record = object(json!({
        "sponsored_discovery_enabled": "yes",
        "sponsored_discovery_measurement_enabled": true,
    }));
    let managed = object(json!({"sponsored_discovery_enabled": false}));
    let settings = effective(&record, &managed);
    assert_eq!(
        Value::Object(settings),
        json!({
            "sponsored_discovery_enabled": false,
            "sponsored_discovery_measurement_enabled": true,
            "managed_discovery_disabled": true,
            "managed_measurement_disabled": false,
        })
    );
}

#[test]
fn compact_matches_python_dumps() {
    let value = PyVal::Dict(vec![
        ("b".to_owned(), PyVal::Int("1".to_owned())),
        ("a".to_owned(), PyVal::Str("é\"\n\u{1F600}".to_owned())),
        (
            "c".to_owned(),
            PyVal::List(vec![PyVal::Null, PyVal::Bool(true), PyVal::Float(1.5)]),
        ),
        ("b".to_owned(), PyVal::Int("2".to_owned())),
    ]);
    assert_eq!(
        compact(&value),
        r#"{"b":2,"a":"\u00e9\"\n\ud83d\ude00","c":[null,true,1.5]}"#
    );
}

#[test]
fn http_dates_parse_like_parsedate() {
    assert_eq!(
        http_date_ms("Sun, 06 Nov 1994 08:49:37 GMT"),
        Some(784_111_777_000)
    );
    assert_eq!(
        http_date_ms("06 Nov 1994 09:49:37 +0100"),
        Some(784_111_777_000)
    );
    assert_eq!(
        http_date_ms("Mon, 09 Nov 2026 00:00:00 GMT"),
        Some(1_794_182_400_000)
    );
    assert_eq!(http_date_ms("garbage"), None);
    assert_eq!(http_date_ms("Sun, 06 Nov 1994 25:49:37 GMT"), None);
}

#[test]
fn placements_cache_and_upstream_failures() {
    let _serial = SERIAL
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let cases: [(Exchange, u16, &str); 4] = [
        (
            Ok((500, None, None, Vec::new())),
            503,
            "discovery_upstream_error",
        ),
        (
            Ok((304, None, None, Vec::new())),
            503,
            "discovery_upstream_error",
        ),
        (
            Err("discovery_transport_failed"),
            503,
            "discovery_transport_failed",
        ),
        (
            Ok((200, None, None, vec![0xff])),
            503,
            "discovery_transport_failed",
        ),
    ];
    for (exchange, status, code) in cases {
        reset_cache_for_tests();
        let answer = placements(true, move |_| exchange, || 0);
        assert_eq!(answer, Answer::Json(status, json!({"error": code})));
    }
    reset_cache_for_tests();
    let seen = Cell::new(0);
    let first = placements(
        true,
        |etag| {
            seen.set(seen.get() + 1);
            assert_eq!(etag, None);
            Ok((200, Some("\"e\"".to_owned()), None, b"not json".to_vec()))
        },
        || 0,
    );
    let again = placements(true, |_| panic!("a fresh snapshot is not refetched"), || 0);
    assert_eq!(first, again);
    assert_eq!(seen.get(), 1);
    assert!(matches!(
        first,
        Answer::Json(400 | 501 | 503, _) | Answer::Raw(200, _)
    ));
    reset_cache_for_tests();
}

#[test]
fn relay_maps_statuses_like_python() {
    let ok = relay("/r", "{}".to_owned(), |path, body| {
        assert_eq!(path, "/r");
        assert_eq!(body, "{}");
        Ok((200, b"{\"ok\":true}".to_vec()))
    });
    assert_eq!(ok, Answer::Raw(200, b"{\"ok\":true}".to_vec()));
    assert_eq!(
        relay("/r", "{}".to_owned(), |_, _| Ok((204, Vec::new()))),
        Answer::Json(503, json!({"error": "discovery_upstream_error"}))
    );
    assert_eq!(
        relay("/r", "{}".to_owned(), |_, _| Ok((429, b"{}".to_vec()))),
        Answer::Raw(429, b"{}".to_vec())
    );
    assert_eq!(
        relay("/r", "{}".to_owned(), |_, _| Ok((500, vec![b' '; 5000]))),
        Answer::Raw(500, br#"{"error":"relay_failed"}"#.to_vec())
    );
    assert_eq!(
        relay("/r", "x".repeat(16_385), |_, _| panic!("not sent")),
        Answer::Json(400, json!({"error": "discovery_request_invalid"}))
    );
    assert_eq!(
        relay("/r", "{}".to_owned(), |_, _| Err(
            "discovery_transport_failed"
        )),
        Answer::Json(503, json!({"error": "discovery_transport_failed"}))
    );
}

#[test]
fn only_a_loopback_http_origin_stands_in_for_the_service() {
    assert!(fixture_origin("http://127.0.0.1:4792"));
    for value in [
        "http://127.0.0.1:0",
        "http://127.0.0.1:",
        "http://127.0.0.1:99999",
        "http://127.0.0.1:80/x",
        "http://localhost:80",
        "https://127.0.0.1:443",
        "http://127.0.0.1:80@evil.example",
        "http://127.0.0.10:80",
    ] {
        assert!(!fixture_origin(value), "{value}");
    }
}

#[test]
fn each_path_family_has_its_own_routes_and_schema() {
    assert_eq!(
        Family::of_placements("/v1/discovery/extensions/placements"),
        Some(Family::V1)
    );
    assert_eq!(
        Family::of_placements("/v1/discovery/extensions/v2/placements"),
        Some(Family::V2)
    );
    assert_eq!(
        Family::of_placements("/v1/discovery/extensions/v3/placements"),
        None
    );
    assert_eq!(
        Family::relay_upstream("/v1/discovery/extensions/v2/events"),
        Some("/api/guard/extensions/discovery/v2/events")
    );
    assert_eq!(
        Family::relay_upstream("/v1/discovery/extensions/renders"),
        Some("/api/guard/extensions/discovery/v1/renders")
    );
    assert_eq!(
        Family::V2.placements_upstream(),
        "/api/guard/extensions/discovery/v2/placements"
    );
    assert_eq!(
        Family::V1.request_schema(),
        "guard-discovery-project-request.v1"
    );
    assert_eq!(
        Family::V2.request_schema(),
        "guard-discovery-project-request.v2"
    );
    assert!(owns("/v1/discovery/extensions/v2/placements"));
}

fn snapshot_body(schema: &str, extension_ids: &[&str]) -> Vec<u8> {
    let placements: Vec<Value> = extension_ids
        .iter()
        .enumerate()
        .map(|(index, id)| {
            json!({
                "publicPlacementId": format!("11111111-1111-4111-8111-{index:012}"),
                "extensionId": id,
                "product": "sponsored",
                "slotIndex": index % 4,
                "windowIndex": Value::Null,
                "startsAt": "2026-10-13T12:00:00.000Z",
                "endsAt": "2026-10-13T12:00:25.000Z",
                "creativeVersion": "cv-1",
                "creative": {"headline": "H", "body": "B", "brandName": "P"}
            })
        })
        .collect();
    let offer = |product: &str| {
        json!({"product": product, "availability": "open", "indicativeAmountCents": 100,
            "currency": "usd", "checkedAt": "2026-10-13T12:00:00.000Z", "quoteRequired": true})
    };
    serde_json::to_vec(&json!({
        "schemaVersion": schema,
        "snapshotId": "22222222-2222-4222-8222-222222222222",
        "state": "ready",
        "enabled": true,
        "reasonCode": Value::Null,
        "generatedAt": "2026-10-13T12:00:00.000Z",
        "leaseExpiresAt": "2026-10-13T12:00:25.000Z",
        "placements": placements,
        "offers": [offer("always"), offer("time_slot"), offer("sponsored")]
    }))
    .unwrap()
}

fn rendered(answer: &Answer) -> Vec<String> {
    let Answer::Raw(200, body) = answer else {
        panic!("expected a projection, got {answer:?}");
    };
    let projection: Value = serde_json::from_slice(body).unwrap();
    projection["snapshot"]["placements"]
        .as_array()
        .unwrap()
        .iter()
        .map(|placement| placement["extensionId"].as_str().unwrap().to_owned())
        .collect()
}

#[test]
fn v2_placements_use_their_own_cache_and_contract() {
    let _turn = SERIAL
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    reset_cache_for_tests();
    const NOW: i64 = 1_791_892_800_500;
    let ids = [
        "browser.example-driver",
        "wallet.example-tool",
        "mcp.example-server",
    ];
    let v2 = placements_in(
        Family::V2,
        true,
        |_| {
            Ok((
                200,
                None,
                None,
                snapshot_body("guard.extensions.discovery.v2", &ids),
            ))
        },
        || NOW,
    );
    assert_eq!(
        rendered(&v2),
        ["browser.example-driver", "mcp.example-server"]
    );

    // The v1 read fetches its own snapshot rather than projecting the cached
    // v2 one, and leaves the v2 cache in place.
    let fetched = Cell::new(false);
    let v1 = placements(
        true,
        |_| {
            fetched.set(true);
            Ok((
                200,
                None,
                None,
                snapshot_body("guard.extensions.discovery.v1", &ids[2..]),
            ))
        },
        || NOW,
    );
    assert!(fetched.get());
    assert_eq!(rendered(&v1), ["mcp.example-server"]);
    let cached = placements_in(Family::V2, true, |_| panic!("v2 is still fresh"), || NOW);
    assert_eq!(cached, v2);
    reset_cache_for_tests();
}
