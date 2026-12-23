use super::*;

fn database() -> Connection {
    let db = Connection::open_in_memory().unwrap();
    db.execute_batch("create table guard_events(event_id integer primary key,event_name text not null,payload_json text not null,occurred_at text not null);
        create table publisher_cache(publisher_key text primary key,payload_json text,updated_at text);
        create table artifact_inventory(artifact_id text,harness text,artifact_name text,artifact_type text,source_scope text,config_path text,publisher text,origin_url text,launch_command text,transport text,first_seen_at text,last_seen_at text,last_changed_at text,last_approved_at text,removed_at text,present integer,last_policy_action text,artifact_hash text);
        create table runtime_receipts(receipt_id text,harness text,artifact_id text,policy_decision text,approval_request_id text);
        create table runtime_receipt_envelopes(receipt_id text,envelope_full_json text,envelope_redacted_json text);
        create table approval_requests(request_id text,status text,resolution_action text,resolved_at text,policy_action text,decision_v2_json text,action_envelope_json text);").unwrap();
    db
}

fn event(db: &Connection, name: &str, raw: &str, when: &str) {
    db.execute(
        "insert into guard_events(event_name,payload_json,occurred_at) values(?,?,?)",
        (name, raw, when),
    )
    .unwrap();
}

fn advisory(db: &Connection, key: &str, raw: &str, when: &str) {
    db.execute(
        "insert into publisher_cache values(?,?,?)",
        (key, raw, when),
    )
    .unwrap();
}

fn read(db: &Connection, publisher: Option<&str>) -> Value {
    let args = json!({"harness":"codex","artifact_id":"subject","publisher":publisher,"max_int_digits":4300,"validate_depth":128});
    history(db, &Args(args.as_object().unwrap())).unwrap()
}

#[test]
fn empty_history_has_exact_shape_and_unrequested_advisories_are_not_decoded() {
    let db = database();
    advisory(&db, "bad", "{broken", "t0");
    assert_eq!(
        read(&db, None),
        json!({"outcome":"history","history":{
            "inventory_item":null,"decision_counts":{},"event_names":[],"advisories":[]
        }})
    );
    assert_eq!(read(&db, Some("publisher")), legacy_decode());
}

#[test]
fn selection_preserves_global_limits_and_tie_order() {
    let db = database();
    for i in 0..1001 {
        let raw = if i == 0 || i == 1 || i == 1000 {
            r#"{"artifact_id":"subject"}"#
        } else {
            r#"{"artifact_id":"other"}"#
        };
        event(&db, &format!("event-{i}"), raw, "t");
    }
    for i in 0..201 {
        let publisher = if i == 0 || i == 199 || i == 200 {
            "publisher"
        } else {
            "other"
        };
        advisory(&db,&format!("cache-{i}"),&json!({"publisher":publisher,"severity":"high","signatureVerified":true,"attestationVerified":false,"advisoryId":format!("id-{i}")}).to_string(),"t");
    }
    let history = read(&db, Some("publisher"))["history"].clone();
    assert_eq!(history["event_names"], json!(["event-1000", "event-1"]));
    assert_eq!(
        history["advisories"],
        json!([
            {"severity":"high","signature_verified":true,"attestation_verified":false,"advisory_id":"id-0"},
            {"severity":"high","signature_verified":true,"attestation_verified":false,"advisory_id":"id-199"},
        ])
    );
}

#[test]
fn ordinary_history_uses_existing_inventory_and_receipt_owners() {
    let db = database();
    db.execute_batch("insert into artifact_inventory values('subject','codex','name','skill','project','/fixture',null,null,null,null,'first','last',null,null,null,1,'allow','hash');
        insert into runtime_receipts values('receipt1','codex','subject','allow',null);
        insert into runtime_receipts values('receipt2','codex','subject','block',null);
        insert into runtime_receipts values('receipt3','claude-code','subject','warn',null);").unwrap();
    event(&db, "change", r#"{"artifact_id":"subject"}"#, "new");
    event(&db, "ignored", r#"{"artifact_id":"other"}"#, "new");
    advisory(
        &db,
        "yes",
        r#"{"publisher":"publisher","signatureVerified":true,"advisoryId":"A"}"#,
        "new",
    );
    advisory(
        &db,
        "no",
        r#"{"publisher":"other","severity":"critical"}"#,
        "old",
    );
    let value = read(&db, Some("publisher"));
    assert_eq!(
        value,
        json!({"outcome":"history","history":{
            "inventory_item":{"first_seen_at":"first","last_seen_at":"last"},
            "decision_counts":{"allow":1,"block":1},
            "event_names":["change"],"advisories":[{"severity":"","signature_verified":true,"attestation_verified":false,"advisory_id":"A"}]
        }})
    );
}

#[test]
fn unusual_or_malformed_eligible_rows_require_legacy_decoder() {
    for raw in [
        "{broken",
        r#"{"artifact_id":"other","ignored":NaN}"#,
        r#"{"artifact_id":"other","ignored":"\ud800"}"#,
    ] {
        let db = database();
        event(&db, "bad", raw, "t");
        assert_eq!(read(&db, None), legacy_decode());
    }
    let db = database();
    advisory(
        &db,
        "odd",
        r#"{"publisher":"publisher","severity":null,"signatureVerified":[1]}"#,
        "t",
    );
    assert_eq!(read(&db, Some("publisher")), legacy_decode());
}

#[test]
fn oversized_event_body_keeps_existing_masking_semantics() {
    let db = database();
    let raw = json!({"artifact_id":"subject","large":"x".repeat(1024*1024)}).to_string();
    event(&db, "masked", &raw, "t");
    assert_eq!(read(&db, None)["history"]["event_names"], json!([]));
}

#[test]
fn byte_budget_pages_advance_without_losing_matching_rows() {
    let db = database();
    for i in 0..4 {
        event(
            &db,
            &format!("event-{i}"),
            &json!({"artifact_id":"subject","large":"a".repeat(350*1024)}).to_string(),
            "t",
        );
        advisory(&db,&format!("cache-{i}"),
            &json!({"publisher":"publisher","advisoryId":format!("id-{i}"),"large":"b".repeat(400*1024)}).to_string(),"t");
    }
    let history = read(&db, Some("publisher"))["history"].clone();
    assert_eq!(
        history["event_names"],
        json!(["event-3", "event-2", "event-1", "event-0"])
    );
    let ids: Vec<_> = history["advisories"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["advisory_id"].clone())
        .collect();
    assert_eq!(
        ids,
        vec![json!("id-0"), json!("id-1"), json!("id-2"), json!("id-3")]
    );
}

#[test]
fn caller_recursion_bound_is_an_explicit_no_write_decode_outcome() {
    let db = database();
    let raw = format!(
        "{{\"artifact_id\":\"subject\",\"nested\":{}null{}}}",
        "[".repeat(16),
        "]".repeat(16)
    );
    event(&db, "nested", &raw, "t");
    let args = json!({"harness":"codex","artifact_id":"subject","publisher":null,"max_int_digits":4300,"validate_depth":8});
    assert_eq!(
        history(&db, &Args(args.as_object().unwrap())).unwrap(),
        legacy_decode()
    );
}

#[test]
fn oversized_first_advisory_row_preserves_legacy_transport_failure() {
    let db = database();
    let raw = json!({"publisher":"unrelated","ignored":"x".repeat(3*1024*1024)}).to_string();
    advisory(&db, "oversized", &raw, "t");
    assert_eq!(read(&db, Some("publisher")), legacy_decode());
    assert_eq!(read(&db, None)["history"]["advisories"], json!([]));
}

#[test]
fn oversized_row_after_global_cap_does_not_trigger_compatibility() {
    let db = database();
    let raw = json!({"publisher":"publisher","ignored":"x".repeat(3*1024*1024)}).to_string();
    advisory(&db, "oversized", &raw, "old");
    for i in 0..200 {
        advisory(
            &db,
            &format!("new-{i}"),
            r#"{"publisher":"other"}"#,
            "recent",
        );
    }
    assert_eq!(
        read(&db, Some("publisher"))["history"]["advisories"],
        json!([])
    );
}
