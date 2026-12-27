//! Replays vectors recorded from the Python Guard Cloud sync helpers before
//! they moved here (`tests/fixtures/runner_sync_authority/vectors.json`).

use serde_json::Value;

use super::dispatch;

const VECTORS: &str = include_str!("../../../../tests/fixtures/runner_sync_authority/vectors.json");

#[test]
fn recorded_python_vectors_replay_exactly() {
    let document: Value = serde_json::from_str(VECTORS).unwrap();
    assert_eq!(document["version"], 1);
    let vectors = document["vectors"].as_array().unwrap();
    assert!(vectors.len() > 800);
    let mut mismatches = Vec::new();
    for vector in vectors {
        let kind = vector["kind"].as_str().unwrap();
        let actual = dispatch(kind, &vector["args"]);
        if actual.as_ref() != Ok(&vector["expected"]) {
            mismatches.push(format!("{kind} / {}", vector["name"]));
        }
    }
    assert!(mismatches.is_empty(), "{mismatches:#?}");
}

#[test]
fn malformed_sync_arguments_are_typed_errors() {
    for kind in [
        "sync_url",
        "pain_signal_batch",
        "value_metrics",
        "completed_event_ids",
        "canonical_rollout",
        "downgrade_reference",
        "policy_simulation",
        "cloud_exceptions",
        "runtime_session_payload",
        "cloud_http_error",
        "stale_intel",
    ] {
        assert!(
            dispatch(kind, &Value::from("not-an-object")).is_err(),
            "{kind}"
        );
        assert!(dispatch(kind, &serde_json::json!({})).is_err(), "{kind}");
    }
}

#[test]
fn cloud_exceptions_read_a_bundle_wider_than_the_transport_allows() {
    let entries: Vec<Value> = (0..5_000)
        .map(|index| {
            serde_json::json!({
                "exceptionId": format!("artifact:npm/pkg-{index}"),
                "scope": "artifact",
                "owner": "sec@example.test",
                "expiresAt": "2099-01-01T00:00:00Z",
            })
        })
        .collect();
    let bundle = serde_json::json!({ "bundleHash": "sha256:abc", "cloudExceptions": entries });
    let answer = dispatch(
        "cloud_exceptions",
        &serde_json::json!({ "policy_bundle": bundle.to_string(), "device_id": null }),
    )
    .unwrap();
    assert_eq!(answer["items"].as_array().unwrap().len(), 5_000);
    for text in ["[]", "{", "\"bundle\""] {
        assert!(dispatch(
            "cloud_exceptions",
            &serde_json::json!({ "policy_bundle": text, "device_id": null }),
        )
        .is_err());
    }
}

#[test]
fn supply_chain_exception_routes_share_the_sync_origin() {
    let route = |route: &str, url: &str| {
        crate::runner_sync_url::sync_url(&serde_json::json!({"route": route, "url": url})).unwrap()
            ["url"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    for (sync, api) in [
        (
            "https://hol.org/api/guard/receipts/sync",
            "https://hol.org/api/guard/supply-chain/exceptions",
        ),
        (
            "https://hol.org/guard/receipts/sync/",
            "https://hol.org/guard/supply-chain/exceptions",
        ),
        (
            "https://hol.org/registry/api/v1/guard/receipts/sync",
            "https://hol.org/registry/api/v1/guard/supply-chain/exceptions",
        ),
    ] {
        assert_eq!(route("supply_chain_exceptions", sync), api);
        assert_eq!(
            route("supply_chain_exceptions_review", sync),
            "https://hol.org/guard/ai-firewall/packages"
        );
    }
    assert_eq!(
        route(
            "supply_chain_exceptions_review",
            "http://127.0.0.1:3017/api/guard/receipts/sync?x=1#y"
        ),
        "http://127.0.0.1:3017/guard/ai-firewall/packages"
    );
}
