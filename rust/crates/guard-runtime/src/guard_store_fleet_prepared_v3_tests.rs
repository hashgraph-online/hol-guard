use super::*;
use guard_contracts::{
    GuardStoreRequestV1, GuardStoreResultV1, RunnerAuthorityResultV1, GUARD_STORE_REQUEST_SCHEMA,
    RUNNER_AUTHORITY_REQUEST_SCHEMA,
};
use rusqlite::params;
use std::cell::RefCell;

thread_local! {
    static AFTER_TABLE_READ: RefCell<Option<Box<dyn FnOnce()>>> = const { RefCell::new(None) };
}
pub(super) fn run_after_table_read() {
    if let Some(callback) = AFTER_TABLE_READ.with(|slot| slot.borrow_mut().take()) {
        callback();
    }
}

const SCHEMA: &str = "create table artifact_inventory (
        artifact_id text, harness text, artifact_name text, artifact_type text, source_scope text,
        config_path text, publisher text, origin_url text, launch_command text, transport text,
        first_seen_at text, last_seen_at text, last_changed_at text, last_approved_at text,
        removed_at text, present integer, last_policy_action text, artifact_hash text,
        primary key (artifact_id, harness)
    ); create table sync_state (state_key text primary key, payload_json text);
    create table guard_review_outbox_events (payload_hash text);";

fn fixture() -> Connection {
    let db = Connection::open_in_memory().unwrap();
    db.execute_batch(SCHEMA).unwrap();
    db
}

fn insert(db: &Connection, name: &str, path: &str) {
    db.execute(
        "insert into artifact_inventory (
        artifact_id, harness, artifact_name, artifact_type, source_scope, config_path,
        first_seen_at, last_seen_at, present, last_policy_action, artifact_hash
    ) values (?1, 'codex', ?1, 'skill', 'workspace', ?2, '2026-10-01T00:00:00Z',
        '2026-10-02T00:00:00Z', 1, 'allow', '')",
        params![name, path],
    )
    .unwrap();
}

fn cache(db: &Connection, prefix: &str) {
    let rows = (0..20).map(|i| json!({
        "harness":"codex","artifact_name":format!("{prefix}-{i}"),"artifact_type":"skill",
        "source_scope":"workspace","config_path":format!("/synthetic/raw-path-sentinel/{}/{prefix}-{i}/SKILL.md","ordinary/".repeat(80)),
        "collection_workspace":"/synthetic","present":true,
        "first_seen_at":"2026-10-01T00:00:00Z","last_seen_at":"2026-10-02T00:00:00Z","artifact_hash":""
    })).collect::<Vec<_>>();
    db.execute(
        "insert or replace into sync_state values(?1,?2)",
        params![AIBOM, json!({"rows":rows}).to_string()],
    )
    .unwrap();
}

fn known_args() -> Map<String, Value> {
    json!({"hash_key":"kkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkk","last":null,
        "now":"2026-11-02T12:00:00+00:00","force_full":false,"detail":true,"max_payload_bytes":65536})
        .as_object().unwrap().clone()
}

fn all_args(mut known: Map<String, Value>) -> Map<String, Value> {
    for (k, v) in json!({"client":{"version":"1"},"machine":{"hostHash":"h"},
        "policy":{"mode":"enforce"},"runtimes":null,"tools":[]})
    .as_object()
    .unwrap()
    {
        known.insert(k.clone(), v.clone());
    }
    known
}

fn result_request(home: &str, kind: &str, args: Map<String, Value>) -> RunnerAuthorityRequestV1 {
    RunnerAuthorityRequestV1 {
        schema: RUNNER_AUTHORITY_REQUEST_SCHEMA.to_owned(),
        request_id: "00000000000000000000000000000000".to_owned(),
        guard_home: home.to_owned(),
        kind: kind.to_owned(),
        args: Value::Object(args),
    }
}

#[test]
fn actual_dispatcher_snapshot_precedes_mutation_and_finish_reads_no_database() {
    let home = tempfile::tempdir().unwrap();
    let path = home.path().join("guard.db");
    let mut writer = Connection::open(&path).unwrap();
    assert_eq!(
        writer
            .query_row("pragma journal_mode=wal", [], |r| r.get::<_, String>(0))
            .unwrap(),
        "wal"
    );
    writer.execute_batch(SCHEMA).unwrap();
    insert(&writer, "table-old", "/synthetic/path");
    cache(&writer, "cache-old");
    let home_text = home.path().to_string_lossy().into_owned();
    let expected_rows = collect(&writer, &home_text).unwrap().unwrap();
    let known = known_args();
    AFTER_TABLE_READ.with(|slot| {
        assert!(slot
            .borrow_mut()
            .replace(Box::new(move || {
                let tx = writer.transaction().unwrap();
                tx.execute("delete from artifact_inventory", []).unwrap();
                insert(&tx, "table-new", "/synthetic/new");
                cache(&tx, "cache-new");
                tx.commit().unwrap();
            }))
            .is_none())
    });
    let call = GuardStoreRequestV1 {
        schema: GUARD_STORE_REQUEST_SCHEMA.to_owned(),
        request_id: "fleet-stateless-prepare".to_owned(),
        store_path: path.to_string_lossy().into_owned(),
        guard_home: home_text.clone(),
        method: PREPARE.to_owned(),
        source: "default".to_owned(),
        busy_timeout_ms: 5000,
        args: known.clone(),
    };
    let wire = crate::guard_store_op::evaluate_guard_store_request(&call).unwrap();
    let reply: GuardStoreResultV1 = serde_json::from_slice(&wire).unwrap();
    assert_eq!(reply.status, "ok");
    assert!(reply.outbox_generation.is_none());
    let payload = reply.payload.unwrap();
    assert_eq!(payload["status"], "prepared");
    let prepared = payload["prepared"].clone();
    assert!(!prepared.to_string().contains("raw-path-sentinel"));
    // The finish owns no DB/path lookup or registry; deserialize only the
    // safe wire carrier, and drop the actual tables before final assembly.
    let writer = Connection::open(&path).unwrap();
    writer
        .execute_batch("drop table artifact_inventory; drop table sync_state;")
        .unwrap();

    let mut old = all_args(known.clone());
    let mut next = all_args(known);
    old.insert("rows".to_owned(), chunks(&expected_rows));
    next.insert(
        "prepared".to_owned(),
        serde_json::from_str(&prepared.to_string()).unwrap(),
    );
    for limit in [1024, 4096, 65536] {
        // The known payload limit is bound to preparation. Varying it here
        // must fail, while the exact original 65536 finishes repeatedly.
        if limit != 65536 {
            let mut altered = next.clone();
            altered.insert("max_payload_bytes".to_owned(), json!(limit));
            assert!(finish(&result_request(&home_text, FINISH, altered)).is_err());
        } else {
            let old = old_result(&result_request(
                &home_text,
                "fleet_posture_build",
                old.clone(),
            ))
            .unwrap();
            let request = result_request(&home_text, FINISH, next.clone());
            assert_eq!(finish(&request).unwrap(), old);
            assert_eq!(finish(&request).unwrap(), old); // no one-use secret state
        }
    }
    let response: RunnerAuthorityResultV1 = serde_json::from_slice(
        &crate::runner_authority_op::evaluate_runner_authority(&result_request(
            &home_text, FINISH, next,
        ))
        .unwrap(),
    )
    .unwrap();
    assert_eq!(response.status, "ok");
}

#[test]
fn keyset_pages_cross_4096_without_materializing_unbounded_rows() {
    let db = fixture();
    db.execute_batch("with recursive seq(n) as (select 1 union all select n+1 from seq where n < 4100)
        insert into artifact_inventory (artifact_id,harness,artifact_name,artifact_type,source_scope,config_path,
        first_seen_at,last_seen_at,present,last_policy_action,artifact_hash)
        select printf('%05d',n),'codex',printf('%05d',n),'skill','workspace','',
        '2026-10-01T00:00:00Z','2026-10-02T00:00:00Z',1,'allow','' from seq;").unwrap();
    let mut cost = 0;
    let table = read_table(&db, &mut cost).unwrap().unwrap();
    assert_eq!(table.len(), 4100);
    assert_eq!(table.last().unwrap()["artifact_name"], "04100");
}

#[test]
fn unsupported_sources_select_legacy_before_probe() {
    let db = fixture();
    let known = known_args();
    let call = || prepare(&db, "/synthetic", &Args(&known)).unwrap();
    assert_eq!(call(), legacy_required()); // carrier overhead larger than empty rows
    insert(&db, "synthetic", "/synthetic/SKILL.md");
    db.execute(
        "update artifact_inventory set publisher=cast(x'ff' as text)",
        [],
    )
    .unwrap();
    assert_eq!(call(), legacy_required());
    db.execute(
        "update artifact_inventory set publisher=null, launch_command=cast(zeroblob(?1) as text)",
        [2 * 1024 * 1024],
    )
    .unwrap();
    assert_eq!(call(), legacy_required());
    db.execute(
        "update artifact_inventory set launch_command=null, config_path=?1",
        ["😀".repeat(365_000)],
    )
    .unwrap();
    assert_eq!(call(), legacy_required());
    db.execute(
        "update artifact_inventory set config_path='/synthetic/SKILL.md'",
        [],
    )
    .unwrap();
    db.execute("insert into sync_state values(?1,'not-json')", [AIBOM])
        .unwrap();
    assert_eq!(call(), legacy_required());
}

#[test]
fn true_old_ascii_bound_and_shape_are_enforced() {
    let args = json!({"rows":[[{"artifact_name":"😀".repeat(365_000)}]]});
    assert!(matches!(
        legacy_request(
            "/synthetic",
            "00000000000000000000000000000000",
            "fleet_posture_build",
            args
        ),
        Err(ERR_TOO_LARGE)
    ));
    let shape = json!({"rows":[(0..4097).map(|_| Value::Null).collect::<Vec<_>>()]});
    assert!(legacy_request(
        "/synthetic",
        "00000000000000000000000000000000",
        "fleet_posture_build",
        shape
    )
    .is_err());
}

#[test]
fn direct_finish_enforces_the_prepared_carrier_cap_before_decode() {
    let request = result_request(
        "/synthetic",
        FINISH,
        json!({"prepared":{"ignored":"x".repeat(CAPTURE_BYTES + 1)}})
            .as_object()
            .unwrap()
            .clone(),
    );
    assert!(matches!(finish(&request), Err(ERR_TOO_LARGE)));
}

#[test]
fn utf8_byte_accounting_preserves_arbitrary_precision_integer_tokens() {
    let raw = "18446744073709551616000000000000000000000000000000000";
    let value: Value = serde_json::from_str(raw).unwrap();
    assert_eq!(utf8_len(&value), Some(raw.len()));
    assert_eq!(canonical_len(&value), Some(raw.len()));
    let envelope = json!({"x":value,"é":"😀"});
    assert_eq!(
        utf8_len(&envelope),
        Some(serde_json::to_vec(&envelope).unwrap().len())
    );
}
