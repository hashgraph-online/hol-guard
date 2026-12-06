use std::path::PathBuf;

use guard_contracts::{LocalCliReallowRequestV1, LOCAL_CLI_REALLOW_REQUEST_SCHEMA};
use rusqlite::{params, Connection};
use serde_json::{json, Value};

use super::{reallow, siblings};
use crate::local_store_read::{schema_checksum, SUPPORTED_SCHEMA_VERSION};

const CLI_ID: &str = "local-cli.approve-merge-sh-0123abcd";
const OLD_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";
const HASH: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const GROUP: &str =
    "connector:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:0123456789abcdef";
const NOW: &str = "2026-11-20T10:01:00Z";

struct Fixture {
    _home: tempfile::TempDir,
    path: PathBuf,
    connection: Connection,
}

impl Fixture {
    fn new() -> Self {
        let home = tempfile::tempdir().expect("temporary guard home");
        let path = home.path().join("guard.db");
        let connection = Connection::open(&path).expect("guard store");
        connection
            .execute_batch(
                "create table local_cli_schema_migration (
                     singleton integer primary key, version integer not null, checksum text not null
                 );
                 create table local_cli_authority (singleton integer primary key, revision integer not null);
                 create table local_cli_observation (
                     cli_id text primary key, identity_hash text not null, surface text not null,
                     kind text not null, name text not null, example_label text not null
                 );
                 create table local_cli_grant (
                     cli_id text primary key, identity_hash text not null,
                     state text not null, revision integer not null, updated_at text not null
                 );
                 create table local_cli_grant_capability (
                     cli_id text not null, capability text not null, state text not null,
                     primary key (cli_id, capability)
                 );
                 create table local_cli_command (
                     cli_id text not null, command_id text not null, name text not null,
                     usage text not null, description text not null, parent_id text,
                     sort_index integer not null, primary key (cli_id, command_id)
                 );
                 create table local_cli_command_grant (
                     cli_id text not null, command_id text not null, state text not null,
                     primary key (cli_id, command_id)
                 );
                 create table approval_requests (
                     request_id text primary key, status text, queue_group_id text,
                     extension_allow_hint_json text, last_seen_at text
                 );",
            )
            .expect("schema");
        connection
            .execute(
                "insert into local_cli_schema_migration values (1, ?1, ?2)",
                params![
                    SUPPORTED_SCHEMA_VERSION,
                    schema_checksum(SUPPORTED_SCHEMA_VERSION)
                ],
            )
            .expect("schema marker");
        connection
            .execute("insert into local_cli_authority values (1, 7)", [])
            .expect("authority");
        connection
            .execute(
                "insert into local_cli_observation
                 (cli_id, identity_hash, surface, kind, name, example_label)
                 values (?1, ?2, 'cli', 'script', 'approve-merge.sh', 'approve-merge.sh')",
                params![CLI_ID, HASH],
            )
            .expect("observation");
        connection
            .execute(
                "insert into local_cli_grant values (?1, ?2, 'allowed', 7, ?3)",
                params![CLI_ID, OLD_HASH, NOW],
            )
            .expect("grant");
        for (index, command_id) in ["root", "--dry-run"].into_iter().enumerate() {
            connection
                .execute(
                    "insert into local_cli_command values (?1, ?2, ?2, ?2, ?2, null, ?3)",
                    params![CLI_ID, command_id, index as i64],
                )
                .expect("catalog");
            connection
                .execute(
                    "insert into local_cli_command_grant values (?1, ?2, 'allow')",
                    params![CLI_ID, command_id],
                )
                .expect("command grant");
        }
        let hint = serde_json::to_string(&json!({
            "schema": "guard.connector-setup-hint.v1",
            "identity_hash": HASH,
            "cli_id": CLI_ID,
            "surface": "cli"
        }))
        .expect("hint");
        for (request_id, group, seen_at) in [
            ("req-1", GROUP, "2026-11-20T10:00:00Z"),
            ("req-2", "connector:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:1111111111111111", "2026-11-20T10:00:01Z"),
        ] {
            connection
                .execute(
                    "insert into approval_requests values (?1, 'pending', ?2, ?3, ?4)",
                    params![request_id, group, hint, seen_at],
                )
                .expect("approval");
        }
        Self {
            _home: home,
            path,
            connection,
        }
    }

    fn request(&self, phase: &str) -> LocalCliReallowRequestV1 {
        LocalCliReallowRequestV1 {
            schema: LOCAL_CLI_REALLOW_REQUEST_SCHEMA.to_owned(),
            request_id: "req-1".to_owned(),
            store_path: self.path.to_string_lossy().into_owned(),
            guard_home: self
                .path
                .parent()
                .expect("home")
                .to_string_lossy()
                .into_owned(),
            busy_timeout_ms: 5_000,
            phase: phase.to_owned(),
            now: NOW.to_owned(),
            expected_revision: (phase == "siblings").then_some(8),
            cli_id: (phase == "siblings").then(|| CLI_ID.to_owned()),
            identity_hash: (phase == "siblings").then(|| HASH.to_owned()),
        }
    }
}

#[test]
fn reallow_moves_changed_identity_and_preserves_command_states() {
    let fixture = Fixture::new();
    let payload = reallow(&fixture.request("reallow")).expect("reallow");
    assert_eq!(payload["status"], "allowed");
    assert_eq!(payload["revision"], 8);
    assert_eq!(payload["command_states"]["--dry-run"], "allow");
    let stored: (String, i64) = fixture
        .connection
        .query_row(
            "select identity_hash, revision from local_cli_grant where cli_id = ?1",
            params![CLI_ID],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .expect("grant row");
    assert_eq!(stored, (HASH.to_owned(), 8));
}

#[test]
fn sibling_selection_returns_matching_pending_ids_from_resident_op() {
    let fixture = Fixture::new();
    let payload = siblings(&fixture.request("siblings")).expect("siblings");
    assert_eq!(payload["status"], "ready");
    assert_eq!(payload["request_ids"], json!(["req-2"]));
}

#[test]
fn sibling_selection_fails_closed_when_local_cli_revision_changed() {
    let fixture = Fixture::new();
    fixture
        .connection
        .execute(
            "update local_cli_authority set revision = 9 where singleton = 1",
            [],
        )
        .expect("revision");
    let payload = siblings(&fixture.request("siblings")).expect("siblings");
    assert_eq!(payload["status"], "skipped");
    assert_eq!(payload["reason"], "local_cli_revision_changed");
    assert_eq!(payload["request_ids"], Value::Array(Vec::new()));
}
