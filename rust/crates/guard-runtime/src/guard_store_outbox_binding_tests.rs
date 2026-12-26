use std::path::PathBuf;

use guard_contracts::{GuardStoreRequestV1, GUARD_STORE_REQUEST_SCHEMA};
use rusqlite::Connection;
use serde_json::{json, Map, Value};

use crate::guard_store_op::evaluate_guard_store_request;
use crate::guard_store_outbox_binding::{
    normalized_binding, refresh_is_noop, refresh_same_subject,
};
use crate::guard_store_outbox_identity::oauth_subject_hash;

const SOURCE: &str = "default";
const GRANT_ID: &str = "grant-alpha";
const WORKSPACE: &str = "ws-alpha";
const MACHINE: &str = "mach-alpha";
const INSTALL: &str = "inst-alpha";

struct Fixture {
    home: PathBuf,
    connection: Connection,
}

impl Fixture {
    fn new(tag: &str) -> Self {
        let nonce = crate::unique_nanos::unique_nanos();
        let home = std::env::temp_dir().join(format!(
            "hol-guard-outbox-binding-{tag}-{}-{nonce}",
            std::process::id()
        ));
        std::fs::create_dir_all(&home).unwrap();
        let home = std::fs::canonicalize(home).unwrap();
        let connection = Connection::open(home.join("guard.db")).unwrap();
        connection
            .execute_batch(
                "pragma journal_mode=wal;
                 create table sync_state (
                   state_key text primary key,
                   payload_json text not null,
                   updated_at text not null
                 );
                 create table guard_devices (
                   device_key text primary key,
                   installation_id text not null
                 );
                 create table guard_review_outbox_events (
                   stream_sequence integer primary key autoincrement,
                   event_id text not null unique,
                   local_request_id text not null,
                   request_sequence integer not null,
                   event_type text not null,
                   event_schema_version integer not null,
                   payload_json text not null,
                   payload_hash text not null,
                   occurred_at text not null,
                   oauth_source text,
                   oauth_subject_hash text,
                   workspace_id text,
                   machine_id text,
                   machine_installation_id text,
                   binding_status text not null,
                   quarantine_reason text,
                   acknowledged_at text,
                   attempt_count integer not null default 0,
                   next_attempt_at text,
                   last_error text,
                   unique(local_request_id, request_sequence)
                 );
                 create index idx_guard_review_outbox_ready
                   on guard_review_outbox_events (
                     oauth_source, oauth_subject_hash, workspace_id, machine_id,
                     machine_installation_id, binding_status, next_attempt_at, stream_sequence
                   );
                 create index idx_guard_review_outbox_quarantine
                   on guard_review_outbox_events (binding_status, quarantine_reason, stream_sequence);
                 create index idx_guard_review_outbox_empty_payload_digest
                   on guard_review_outbox_events (payload_hash) where payload_hash = '';
                 create table guard_review_outbox_request_sequences (
                   local_request_id text primary key,
                   last_sequence integer not null,
                   oauth_source text,
                   oauth_subject_hash text,
                   workspace_id text,
                   machine_id text,
                   machine_installation_id text
                 );",
            )
            .unwrap();
        Self { home, connection }
    }

    fn set_binding(&self, grant_id: &str, workspace_id: &str, machine_id: &str, install_id: &str) {
        let payload = json!({
            "grant_id": grant_id,
            "workspace_id": workspace_id,
            "machine_id": machine_id,
        })
        .to_string();
        self.connection
            .execute(
                "insert or replace into sync_state (state_key, payload_json, updated_at) \
                 values ('oauth_local_credentials', ?1, '2026-12-07T00:00:00Z')",
                [payload],
            )
            .unwrap();
        self.connection
            .execute(
                "insert or replace into guard_devices (device_key, installation_id) \
                 values ('local-device', ?1)",
                [install_id],
            )
            .unwrap();
    }

    fn insert_ready_event(
        &self,
        request_id: &str,
        subject_hash: &str,
        workspace_id: &str,
        machine_id: &str,
        install_id: &str,
    ) {
        let payload = json!({ "localRequestId": request_id }).to_string();
        self.connection
            .execute(
                "insert into guard_review_outbox_events (
                   event_id, local_request_id, request_sequence, event_type,
                   event_schema_version, payload_json, payload_hash, occurred_at,
                   oauth_source, oauth_subject_hash, workspace_id,
                   machine_id, machine_installation_id, binding_status
                 ) values (
                   ?1, ?2, 1, 'review.request.created', 1, ?3, 'hash-init',
                   '2026-12-07T00:00:00Z', ?4, ?5, ?6, ?7, ?8, 'ready'
                 )",
                rusqlite::params![
                    format!("evt-{request_id}"),
                    request_id,
                    payload,
                    SOURCE,
                    subject_hash,
                    workspace_id,
                    machine_id,
                    install_id,
                ],
            )
            .unwrap();
        self.connection
            .execute(
                "insert into guard_review_outbox_request_sequences (
                   local_request_id, last_sequence, oauth_source, oauth_subject_hash,
                   workspace_id, machine_id, machine_installation_id
                 ) values (?1, 1, ?2, ?3, ?4, ?5, ?6)",
                rusqlite::params![
                    request_id,
                    SOURCE,
                    subject_hash,
                    workspace_id,
                    machine_id,
                    install_id,
                ],
            )
            .unwrap();
    }

    fn call(&self, method: &str, args: Map<String, Value>) -> Value {
        let request = GuardStoreRequestV1 {
            schema: GUARD_STORE_REQUEST_SCHEMA.to_owned(),
            request_id: format!("req-{method}"),
            guard_home: self.home.to_string_lossy().into_owned(),
            store_path: self.home.join("guard.db").to_string_lossy().into_owned(),
            source: SOURCE.to_owned(),
            busy_timeout_ms: 500,
            method: method.to_owned(),
            args,
        };
        let bytes = evaluate_guard_store_request(&request).unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.home);
    }
}

#[test]
fn refresh_candidate_scan_uses_covering_ready_index() {
    let fixture = Fixture::new("plan");
    let subject = oauth_subject_hash(GRANT_ID).unwrap();
    fixture.set_binding(GRANT_ID, WORKSPACE, MACHINE, INSTALL);
    for idx in 0..32 {
        fixture.insert_ready_event(&format!("req-{idx}"), &subject, WORKSPACE, MACHINE, INSTALL);
    }
    let mut stmt = fixture
        .connection
        .prepare(
            "explain query plan \
             select stream_sequence from guard_review_outbox_events \
             where oauth_source = ?1 and oauth_subject_hash = ?2 and workspace_id = ?3 \
             and binding_status = 'ready' \
             and (machine_id is not ?4 or machine_installation_id is not ?5)",
        )
        .unwrap();
    let details: Vec<String> = stmt
        .query_map(
            rusqlite::params![SOURCE, subject, WORKSPACE, MACHINE, INSTALL],
            |row| row.get::<_, String>(3),
        )
        .unwrap()
        .map(Result::unwrap)
        .collect();
    let joined = details.join(" | ");
    assert!(
        joined.contains("COVERING INDEX idx_guard_review_outbox_ready"),
        "expected covering index plan, got: {joined}"
    );
}

#[test]
fn steady_state_refresh_writes_zero_rows_and_skips_write_lock() {
    let fixture = Fixture::new("noop");
    let subject = oauth_subject_hash(GRANT_ID).unwrap();
    fixture.set_binding(GRANT_ID, WORKSPACE, MACHINE, INSTALL);
    for idx in 0..8 {
        fixture.insert_ready_event(&format!("req-{idx}"), &subject, WORKSPACE, MACHINE, INSTALL);
    }

    let before = fixture.connection.total_changes();
    assert_eq!(
        refresh_same_subject(&fixture.connection, SOURCE).unwrap(),
        0
    );
    assert_eq!(
        fixture.connection.total_changes(),
        before,
        "steady-state refresh must not rewrite matching request_sequences rows"
    );

    let binding = normalized_binding([&subject, WORKSPACE, MACHINE, INSTALL]).unwrap();
    assert!(refresh_is_noop(&fixture.connection, SOURCE, Some(&binding)).unwrap());

    // Hold an exclusive write transaction on a second connection. A no-op
    // refresh op must still complete without contending for BEGIN IMMEDIATE.
    let writer = Connection::open(fixture.home.join("guard.db")).unwrap();
    writer.execute_batch("begin immediate").unwrap();
    let mut args = Map::new();
    args.insert("oauth_subject_hash".into(), Value::from(subject.clone()));
    args.insert("workspace_id".into(), Value::from(WORKSPACE));
    args.insert("machine_id".into(), Value::from(MACHINE));
    args.insert("machine_installation_id".into(), Value::from(INSTALL));
    let reply = fixture.call("refresh_review_event_outbox_binding_for_identity", args);
    assert_eq!(reply["status"], json!("ok"));
    assert_eq!(reply["payload"], json!(0));
    assert!(reply["outbox_generation"].is_null());
    writer.execute_batch("rollback").unwrap();
}

#[test]
fn refresh_updates_only_mismatched_machine_metadata_and_quarantines_other_identities() {
    let fixture = Fixture::new("mutate");
    let subject = oauth_subject_hash(GRANT_ID).unwrap();
    let other_subject = oauth_subject_hash("grant-other").unwrap();
    fixture.set_binding(GRANT_ID, WORKSPACE, "mach-new", "inst-new");
    fixture.insert_ready_event("req-same", &subject, WORKSPACE, "mach-new", "inst-new");
    fixture.insert_ready_event("req-old-mach", &subject, WORKSPACE, MACHINE, INSTALL);
    fixture.insert_ready_event(
        "req-other-subj",
        &other_subject,
        WORKSPACE,
        MACHINE,
        INSTALL,
    );

    let binding = normalized_binding([&subject, WORKSPACE, "mach-new", "inst-new"]).unwrap();
    assert!(!refresh_is_noop(&fixture.connection, SOURCE, Some(&binding)).unwrap());

    let mut args = Map::new();
    args.insert("oauth_subject_hash".into(), Value::from(subject.clone()));
    args.insert("workspace_id".into(), Value::from(WORKSPACE));
    args.insert("machine_id".into(), Value::from("mach-new"));
    args.insert("machine_installation_id".into(), Value::from("inst-new"));
    let reply = fixture.call("refresh_review_event_outbox_binding_for_identity", args);
    assert_eq!(reply["status"], json!("ok"));
    assert_eq!(reply["payload"], json!(2));

    let (mach, inst, hash): (String, String, String) = fixture
        .connection
        .query_row(
            "select machine_id, machine_installation_id, payload_hash \
             from guard_review_outbox_events where local_request_id = 'req-old-mach'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap();
    assert_eq!(mach, "mach-new");
    assert_eq!(inst, "inst-new");
    assert_ne!(hash, "hash-init");

    let (seq_mach, seq_inst): (String, String) = fixture
        .connection
        .query_row(
            "select machine_id, machine_installation_id \
             from guard_review_outbox_request_sequences where local_request_id = 'req-old-mach'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert_eq!(seq_mach, "mach-new");
    assert_eq!(seq_inst, "inst-new");

    let (status, reason): (String, Option<String>) = fixture
        .connection
        .query_row(
            "select binding_status, quarantine_reason \
             from guard_review_outbox_events where local_request_id = 'req-other-subj'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert_eq!(status, "quarantined");
    assert_eq!(
        reason.as_deref(),
        Some("identity_changed_requires_confirmation")
    );

    // Subsequent refresh is now a clean no-op.
    assert!(refresh_is_noop(&fixture.connection, SOURCE, Some(&binding)).unwrap());
}

#[test]
fn refresh_for_identity_still_rejects_blank_binding_args() {
    let fixture = Fixture::new("invalid");
    let mut args = Map::new();
    args.insert("oauth_subject_hash".into(), Value::from("   "));
    args.insert("workspace_id".into(), Value::from(WORKSPACE));
    args.insert("machine_id".into(), Value::from(MACHINE));
    args.insert("machine_installation_id".into(), Value::from(INSTALL));
    let reply = fixture.call("refresh_review_event_outbox_binding_for_identity", args);
    assert_eq!(reply["status"], json!("error"));
    assert_eq!(reply["code"], json!("native_guard_store_value_error"));
}
