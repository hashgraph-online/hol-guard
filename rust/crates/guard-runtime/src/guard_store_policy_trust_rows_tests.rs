//! The policy bundle trust rows, read as one view, and the Review
//! verification keyring write.

use rusqlite::Connection;
use serde_json::{json, Value};

use super::*;

const NOW: &str = "2026-11-21T12:00:00Z";

fn store() -> Connection {
    let connection = Connection::open_in_memory().unwrap();
    connection
        .execute_batch(
            "create table sync_state (
               state_key text primary key, payload_json text not null,
               updated_at text not null);",
        )
        .unwrap();
    connection
}

fn call(connection: &Connection, method: &str, args: Value) -> StoreResult<Value> {
    let map = args.as_object().cloned().unwrap_or_default();
    dispatch(connection, method, &Args(&map))
}

fn put(connection: &Connection, key: &str, payload: &str) {
    connection
        .execute(
            "insert or replace into sync_state values (?1, ?2, ?3)",
            rusqlite::params![key, payload, NOW],
        )
        .unwrap();
}

fn rows(connection: &Connection) -> Value {
    call(connection, "policy_bundle_trust_rows", json!({})).unwrap()
}

#[test]
fn an_empty_store_reads_every_row_as_null() {
    let view = rows(&store());
    let fields = view.as_object().unwrap();
    assert_eq!(fields.len(), 13);
    assert_eq!(view["policy_bundle_deferred"], json!(false));
    assert_eq!(view["unreadable_rows"], json!([]));
    assert!(fields
        .iter()
        .filter(|(name, _)| !matches!(name.as_str(), "policy_bundle_deferred" | "unreadable_rows"))
        .all(|(_, value)| value.is_null()));
}

#[test]
fn every_row_is_read_under_its_own_key() {
    let connection = store();
    let keys = [
        (BUNDLE_KEY, "policy_bundle"),
        (KEYRING_KEY, "policy_bundle_keyring"),
        (CHECKPOINT_KEY, "acceptance_checkpoint"),
        (PROVENANCE_KEY, "managed_keyring_provenance"),
        (SUPPLY_CHAIN_KEYRING_KEY, "supply_chain_keyring"),
        (REVIEW_KEYRING_KEY, "review_verification_keyring"),
        (ACK_KEY, "policy_bundle_ack"),
        (SYNC_SUMMARY_KEY, "sync_summary"),
        (LAST_ERROR_KEY, "policy_bundle_last_error"),
    ];
    for (key, _) in keys {
        put(&connection, key, &json!({ "row": key }).to_string());
    }
    let view = rows(&connection);
    for (key, field) in keys {
        assert_eq!(view[field], json!({ "row": key }), "{field}");
    }
}

#[test]
fn arrays_pass_through_and_scalars_read_as_null() {
    let connection = store();
    put(&connection, REVIEW_KEYRING_KEY, r#"[{"key_id":"k1"}]"#);
    put(&connection, KEYRING_KEY, "7");
    put(&connection, ACK_KEY, "not json");
    let view = rows(&connection);
    assert_eq!(
        view["review_verification_keyring"],
        json!([{ "key_id": "k1" }])
    );
    assert!(view["policy_bundle_keyring"].is_null());
    assert!(view["policy_bundle_ack"].is_null());
    assert_eq!(view["unreadable_rows"], json!([]));
}

#[test]
fn trust_rows_that_are_not_json_are_named() {
    let connection = store();
    for key in TRUST_KEYS {
        put(&connection, key, "not json");
    }
    put(&connection, ACK_KEY, "not json");
    put(&connection, BUNDLE_KEY, "not json");
    let view = rows(&connection);
    assert_eq!(view["unreadable_rows"], json!(TRUST_KEYS));
    assert!(view["policy_bundle_keyring"].is_null());
    let keys_only = call(
        &connection,
        "policy_bundle_trust_rows",
        json!({"keys_only": true}),
    )
    .unwrap();
    assert_eq!(keys_only["unreadable_rows"], json!(TRUST_KEYS));
}

#[test]
fn only_the_workspace_id_leaves_the_credential_row() {
    let connection = store();
    put(
        &connection,
        OAUTH_CREDENTIALS_KEY,
        r#"{"workspace_id":"ws-1","access_material":"never-read"}"#,
    );
    let view = rows(&connection);
    assert_eq!(view["workspace_id"], json!("ws-1"));
    assert!(!view.to_string().contains("never-read"));
}

#[test]
fn a_blank_or_non_text_workspace_id_reads_as_null() {
    let connection = store();
    for payload in [
        r#"{"workspace_id":"  "}"#,
        r#"{"workspace_id":42}"#,
        r#"{}"#,
        r#"["ws-1"]"#,
    ] {
        put(&connection, OAUTH_CREDENTIALS_KEY, payload);
        assert!(rows(&connection)["workspace_id"].is_null(), "{payload}");
    }
}

#[test]
fn the_review_keyring_write_replaces_the_row() {
    let connection = store();
    let keys = json!([{ "key_id": "k1" }, { "key_id": "k2" }]);
    call(
        &connection,
        "record_review_verification_keyring",
        json!({ "keys": keys, "now": NOW }),
    )
    .unwrap();
    assert_eq!(rows(&connection)["review_verification_keyring"], keys);
    call(
        &connection,
        "record_review_verification_keyring",
        json!({ "keys": [], "now": NOW }),
    )
    .unwrap();
    assert_eq!(rows(&connection)["review_verification_keyring"], json!([]));
}

#[test]
fn a_malformed_keyring_write_stores_nothing() {
    let connection = store();
    for args in [
        json!({ "keys": [{ "key_id": "k1" }, "k2"], "now": NOW }),
        json!({ "keys": { "key_id": "k1" }, "now": NOW }),
        json!({ "now": NOW }),
        json!({ "keys": [], "now": " " }),
        json!({ "keys": [] }),
    ] {
        assert!(
            call(
                &connection,
                "record_review_verification_keyring",
                args.clone()
            )
            .is_err(),
            "{args}"
        );
    }
    assert!(rows(&connection)["review_verification_keyring"].is_null());
}

#[test]
fn an_unknown_method_is_refused() {
    assert!(call(&store(), "policy_bundle_trust_rows_extra", json!({})).is_err());
    assert!(handles("policy_bundle_trust_rows"));
    assert!(handles("record_review_verification_keyring"));
    assert!(!handles("cached_policy_bundle"));
}

#[test]
fn keys_only_leaves_the_bundle_out() {
    let connection = store();
    put(&connection, BUNDLE_KEY, r#"{"bundleVersion":"7"}"#);
    put(&connection, KEYRING_KEY, r#"{"keys":[]}"#);
    let view = call(
        &connection,
        "policy_bundle_trust_rows",
        json!({ "keys_only": true }),
    )
    .unwrap();
    assert!(view["policy_bundle"].is_null());
    assert_eq!(view["policy_bundle_deferred"], json!(false));
    assert_eq!(view["policy_bundle_keyring"], json!({ "keys": [] }));
    assert_eq!(
        rows(&connection)["policy_bundle"],
        json!({ "bundleVersion": "7" })
    );
}

#[test]
fn a_bundle_too_large_for_the_reply_is_deferred_with_its_stamp() {
    let connection = store();
    let large = json!({ "rules": "x".repeat(BUNDLE_INLINE_BYTES) }).to_string();
    put(&connection, BUNDLE_KEY, &large);
    put(&connection, KEYRING_KEY, r#"{"keys":[]}"#);
    let view = rows(&connection);
    assert!(view["policy_bundle"].is_null());
    assert_eq!(view["policy_bundle_deferred"], json!(true));
    assert_eq!(
        view["policy_bundle_stamp"],
        bundle_pages::stamp(&large, NOW, BUNDLE_KEY)
    );
    assert_eq!(view["policy_bundle_keyring"], json!({ "keys": [] }));
    assert!(view.to_string().len() < BUNDLE_INLINE_BYTES);
}

#[test]
fn the_last_good_bundle_takes_the_bundle_place_when_asked() {
    let connection = store();
    put(&connection, BUNDLE_KEY, r#"{"bundleVersion":"9"}"#);
    put(&connection, LAST_GOOD_KEY, r#"{"bundleVersion":"7"}"#);
    put(&connection, KEYRING_KEY, r#"{"keys":[]}"#);
    let view = call(
        &connection,
        "policy_bundle_trust_rows",
        json!({ "bundle": "last_good" }),
    )
    .unwrap();
    assert_eq!(view["policy_bundle"], json!({ "bundleVersion": "7" }));
    assert_eq!(view["policy_bundle_keyring"], json!({ "keys": [] }));
    let current = call(
        &connection,
        "policy_bundle_trust_rows",
        json!({ "bundle": "current" }),
    )
    .unwrap();
    assert_eq!(current["policy_bundle"], json!({ "bundleVersion": "9" }));
}

#[test]
fn a_missing_or_large_last_good_bundle_reads_like_the_current_one() {
    let connection = store();
    let args = json!({ "bundle": "last_good" });
    let empty = call(&connection, "policy_bundle_trust_rows", args.clone()).unwrap();
    assert!(empty["policy_bundle"].is_null());
    assert_eq!(empty["policy_bundle_deferred"], json!(false));
    let large = json!({ "rules": "x".repeat(BUNDLE_INLINE_BYTES) }).to_string();
    put(&connection, LAST_GOOD_KEY, &large);
    let view = call(&connection, "policy_bundle_trust_rows", args).unwrap();
    assert_eq!(view["policy_bundle_deferred"], json!(true));
    assert_eq!(
        view["policy_bundle_stamp"],
        bundle_pages::stamp(&large, NOW, LAST_GOOD_KEY)
    );
}

#[test]
fn an_unknown_bundle_role_is_refused() {
    for role in [json!("previous"), json!(""), json!(7)] {
        assert!(call(
            &store(),
            "policy_bundle_trust_rows",
            json!({ "bundle": role }),
        )
        .is_err());
    }
}

#[test]
fn deferred_pages_and_full_snapshots_bind_content_even_when_metadata_repeats() {
    use base64ct::{Base64, Encoding};

    let connection = store();
    // Cross a byte-page boundary inside a UTF-8 sequence.
    let large = format!(
        "{{\"rules\":\"{}😀{}\"}}",
        "x".repeat(bundle_pages::PAGE_BYTES - 12),
        "y".repeat(BUNDLE_INLINE_BYTES)
    );
    put(&connection, BUNDLE_KEY, &large);
    let view = rows(&connection);
    let stamp = view["policy_bundle_stamp"].clone();
    let mut decoded = Vec::new();
    while decoded.len() < large.len() {
        let reply = call(
            &connection,
            "policy_bundle_trust_page",
            json!({
                "bundle": "current", "stamp": stamp, "offset": decoded.len(),
            }),
        )
        .unwrap();
        assert_eq!(reply["changed"], false);
        assert_eq!(reply["stamp"], stamp);
        assert_eq!(reply["offset"], decoded.len());
        assert!(reply.to_string().len() < guard_contracts::MAX_NATIVE_RESPONSE_BYTES);
        decoded.extend(Base64::decode_vec(reply["page_b64"].as_str().unwrap()).unwrap());
        assert_eq!(reply["next_offset"], decoded.len());
    }
    assert_eq!(decoded, large.as_bytes());
    // Neither the timestamp nor length changes. The final snapshot and
    // assembled content witness must notice replacement content.
    let replacement = large.replace('y', "z");
    assert_eq!(replacement.len(), large.len());
    put(&connection, BUNDLE_KEY, &replacement);
    let changed = call(
        &connection,
        "policy_bundle_trust_page",
        json!({
            "bundle": "current", "stamp": stamp, "offset": bundle_pages::PAGE_BYTES,
        }),
    )
    .unwrap();
    // Metadata still matches: each page is correlation only. The final full
    // snapshot detects the change, and a mixed assembly cannot match the
    // initial full digest even if a writer later restores the old row.
    assert_eq!(changed["changed"], false);
    let mixed = Base64::decode_vec(changed["page_b64"].as_str().unwrap()).unwrap();
    assert_ne!(
        &decoded[bundle_pages::PAGE_BYTES..bundle_pages::PAGE_BYTES + mixed.len()],
        mixed.as_slice()
    );
    assert_ne!(rows(&connection)["policy_bundle_stamp"], stamp);
}

#[test]
fn deferred_pages_cannot_read_unrelated_sync_keys_or_confuse_roles() {
    let connection = store();
    let large = format!("{{\"rules\":\"{}\"}}", "x".repeat(BUNDLE_INLINE_BYTES));
    put(&connection, BUNDLE_KEY, &large);
    put(&connection, LAST_GOOD_KEY, &large.replace('x', "z"));
    put(&connection, OAUTH_CREDENTIALS_KEY, &large);
    let stamp = rows(&connection)["policy_bundle_stamp"].clone();
    for role in ["oauth_local_credentials", "policy_bundle_keyring", ""] {
        assert!(call(
            &connection,
            "policy_bundle_trust_page",
            json!({
                "bundle": role, "stamp": stamp, "offset": 0,
            })
        )
        .is_err());
    }
    assert!(call(
        &connection,
        "policy_bundle_trust_page",
        json!({
            "bundle": "last_good", "stamp": stamp, "offset": 0,
        })
    )
    .is_err());
    // The distinct role has an independently hashed stamp.
    let last_good = call(
        &connection,
        "policy_bundle_trust_rows",
        json!({"bundle": "last_good"}),
    )
    .unwrap();
    assert_ne!(last_good["policy_bundle_stamp"], stamp);
    for offset in [-1, 1, large.len() as i64, i64::MAX] {
        assert!(call(
            &connection,
            "policy_bundle_trust_page",
            json!({
                "bundle": "current", "stamp": stamp, "offset": offset,
            })
        )
        .is_err());
    }
    assert!(call(
        &connection,
        "policy_bundle_trust_page",
        json!({
            "bundle": "current", "stamp": {"bytes": large.len(), "updated_at": NOW}, "offset": 0,
        })
    )
    .is_err());
    connection
        .execute("delete from sync_state where state_key = ?", [BUNDLE_KEY])
        .unwrap();
    assert_eq!(
        call(
            &connection,
            "policy_bundle_trust_page",
            json!({
                "bundle": "current", "stamp": stamp, "offset": 0,
            })
        )
        .unwrap(),
        json!({"changed": true})
    );
}

#[test]
fn deferred_page_method_is_negotiated_and_read_only() {
    use crate::guard_store_op_kind::{method_kind, Kind};
    assert!(crate::resident_op_features::RESIDENT_OP_FEATURES.contains(&BUNDLE_PAGES_FEATURE));
    assert!(matches!(
        method_kind("policy_bundle_trust_page"),
        Some(Kind::Snapshot)
    ));
}

#[test]
fn stored_ascii_expansion_bound_and_direct_page_request_limits() {
    use base64ct::{Base64, Encoding};

    let connection = store();
    let count = 3 * 1024 * 1024 - "{\"rules\":\"\"}".len();
    let raw = format!("{{\"rules\":\"{}\"}}", "\\ud83d\\ude00".repeat(count));
    assert!(raw.len() > 3 * 1024 * 1024);
    assert!(raw.len() <= bundle_pages::MAX_STORED_BYTES);
    put(&connection, BUNDLE_KEY, &raw);
    let stamp = rows(&connection)["policy_bundle_stamp"].clone();
    let mut decoded = Vec::new();
    while decoded.len() < raw.len() {
        let reply = call(
            &connection,
            "policy_bundle_trust_page",
            json!({
                "bundle": "current", "stamp": stamp, "offset": decoded.len(),
            }),
        )
        .unwrap();
        decoded.extend(Base64::decode_vec(reply["page_b64"].as_str().unwrap()).unwrap());
    }
    assert_eq!(decoded, raw.as_bytes());
    assert_eq!(rows(&connection)["policy_bundle_stamp"], stamp);

    let oversized = "x".repeat(bundle_pages::MAX_STORED_BYTES + 1);
    put(&connection, BUNDLE_KEY, &oversized);
    assert!(call(&connection, "policy_bundle_trust_rows", json!({})).is_err());
    assert!(call(&connection, "policy_bundle_trust_page", json!({
        "bundle": "current", "stamp": bundle_pages::stamp(&oversized, NOW, BUNDLE_KEY), "offset": 0,
    })).is_err());
    assert_eq!(
        call(
            &connection,
            "policy_bundle_trust_page",
            json!({
                "bundle": "current", "stamp": stamp, "offset": 0,
            })
        )
        .unwrap(),
        json!({"changed": true})
    );
    assert!(call(
        &connection,
        "policy_bundle_trust_rows",
        json!({"keys_only": true})
    )
    .is_ok());
}
