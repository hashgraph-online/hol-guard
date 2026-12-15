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
                     kind text not null, name text not null, interpreter_name text,
                     example_label text not null, observed_count integer not null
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
                 );
                 create table sync_state (
                     state_key text primary key, payload_json text not null, updated_at text not null
                 );
                 create table guard_events (
                     id integer primary key, event_name text not null,
                     payload_json text not null, occurred_at text not null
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
                 (cli_id, identity_hash, surface, kind, name, example_label, observed_count)
                 values (?1, ?2, 'cli', 'script', 'approve-merge.sh', 'approve-merge.sh', 1)",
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
        connection
            .execute(
                "insert into sync_state values (?1, ?2, ?3)",
                params![
                    "custom_extension_continuity",
                    serde_json::to_string(&json!({
                        "cloud_revision": 4,
                        "items": {
                            CLI_ID: {
                                "identity_hash": OLD_HASH,
                                "status": "active"
                            }
                        }
                    }))
                    .expect("continuity state"),
                    NOW,
                ],
            )
            .expect("continuity state row");
        connection
            .execute(
                "insert into sync_state values (?1, ?2, ?3)",
                params!["custom_extension_continuity_local_removals", "{}", NOW,],
            )
            .expect("continuity removals row");
        let hint = serde_json::to_string(&json!({
            "schema": "guard.connector-setup-hint.v1",
            "identity_hash": HASH,
            "cli_id": CLI_ID,
            "surface": "cli",
            "display_name": "approve-merge.sh",
            "deep_link": "/extensions/local-cli/local-cli.approve-merge-sh-0123abcd",
            "card_recommendation": {"state": "allowed", "capabilities": []},
            "risk_classes": []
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
    let removals: Value = fixture
        .connection
        .query_row(
            "select payload_json from sync_state where state_key = ?1",
            params!["custom_extension_continuity_local_removals"],
            |row| {
                let raw: String = row.get(0)?;
                Ok(serde_json::from_str(&raw).expect("removals JSON"))
            },
        )
        .expect("removals row");
    assert_eq!(removals[CLI_ID]["identity_hash"], HASH);
    assert_eq!(removals[CLI_ID]["state"], "allowed");
    let active: Value = fixture
        .connection
        .query_row(
            "select payload_json from sync_state where state_key = ?1",
            params!["custom_extension_continuity"],
            |row| {
                let raw: String = row.get(0)?;
                Ok(serde_json::from_str(&raw).expect("continuity JSON"))
            },
        )
        .expect("continuity row");
    assert_eq!(active["items"][CLI_ID]["status"], "locally_overridden");
    assert_eq!(
        active["items"][CLI_ID]["reason"],
        "local_authority_preserved"
    );
    let event: (String, String) = fixture
        .connection
        .query_row(
            "select event_name, payload_json from guard_events order by id desc limit 1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .expect("continuity event");
    assert_eq!(event.0, "custom_extension_continuity/locally_overridden");
    assert!(event.1.contains(CLI_ID));
}

#[test]
fn sibling_selection_returns_matching_pending_ids_from_resident_op() {
    let fixture = Fixture::new();
    reallow(&fixture.request("reallow")).expect("reallow");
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

#[test]
fn sibling_selection_rejects_overflow_after_origin_filtering() {
    let fixture = Fixture::new();
    fixture
        .connection
        .execute(
            "insert into approval_requests
             (request_id, status, queue_group_id, extension_allow_hint_json, last_seen_at)
             values ('malformed-sibling', 'pending', ?1, null, '2026-11-21T10:00:00Z')",
            params![GROUP],
        )
        .expect("malformed sibling");
    for index in 0..super::MAX_SIBLINGS {
        fixture
            .connection
            .execute(
                "insert into approval_requests
                 (request_id, status, queue_group_id, extension_allow_hint_json, last_seen_at)
                 select ?1, status, queue_group_id, extension_allow_hint_json, '2026-11-19T10:00:00Z'
                 from approval_requests where request_id = 'req-2'",
                params![format!("overflow-{index:04}")],
            )
            .expect("overflow sibling");
    }
    reallow(&fixture.request("reallow")).expect("reallow");
    assert_eq!(
        siblings(&fixture.request("siblings")).unwrap_err(),
        "native_local_cli_reallow_siblings_too_many"
    );
}

#[test]
fn reallow_rejects_blocked_grants_and_unchanged_identities() {
    let blocked = Fixture::new();
    blocked
        .connection
        .execute(
            "update local_cli_grant set state = 'blocked' where cli_id = ?1",
            params![CLI_ID],
        )
        .expect("blocked grant");
    assert_eq!(
        reallow(&blocked.request("reallow")).unwrap()["status"],
        "unchanged"
    );

    let unchanged = Fixture::new();
    unchanged
        .connection
        .execute(
            "update local_cli_grant set identity_hash = ?1 where cli_id = ?2",
            params![HASH, CLI_ID],
        )
        .expect("same identity");
    assert_eq!(
        reallow(&unchanged.request("reallow")).unwrap()["status"],
        "unchanged"
    );
}

#[test]
fn reallow_rejects_mismatched_observations_and_surfaces() {
    let mismatch = Fixture::new();
    mismatch
        .connection
        .execute(
            "update local_cli_observation set identity_hash = ?1 where cli_id = ?2",
            params![
                "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                CLI_ID
            ],
        )
        .expect("mismatched observation");
    assert_eq!(
        reallow(&mismatch.request("reallow")).unwrap()["status"],
        "unchanged"
    );

    let package_script = Fixture::new();
    package_script
        .connection
        .execute(
            "update local_cli_observation set surface = 'package-scripts' where cli_id = ?1",
            params![CLI_ID],
        )
        .expect("package-script surface");
    assert_eq!(
        reallow(&package_script.request("reallow")).unwrap()["status"],
        "unchanged"
    );
}

#[test]
fn reallow_rejects_incomplete_connector_hints_and_old_schema() {
    let malformed = Fixture::new();
    malformed
        .connection
        .execute(
            "update approval_requests set extension_allow_hint_json = ?1 where request_id = 'req-1'",
            params![serde_json::to_string(&json!({
                "schema": "guard.connector-setup-hint.v1",
                "identity_hash": HASH,
                "cli_id": CLI_ID,
                "surface": "cli"
            }))
            .expect("malformed hint")],
        )
        .expect("malformed hint row");
    assert_eq!(
        reallow(&malformed.request("reallow")).unwrap()["status"],
        "unchanged"
    );

    let old_schema = Fixture::new();
    old_schema
        .connection
        .execute(
            "update local_cli_schema_migration set version = 13, checksum = ?1 where singleton = 1",
            params![schema_checksum(13)],
        )
        .expect("old schema marker");
    assert_eq!(
        reallow(&old_schema.request("reallow")).unwrap_err(),
        "native_local_cli_reallow_schema_outdated"
    );
}

#[test]
fn resident_continuity_wire_preserves_planned_item_order_and_spacing() {
    let writes = json!([
        {
            "stores": ["state"],
            "payload": {
                "items": {
                    "first": {"status": "active"},
                    "second": {"status": "active"}
                },
                "schema": "guard.custom-extension-continuity.v1"
            },
            "item_order": ["second", "first"]
        },
        {"stores": ["removals"], "payload": {}, "item_order": null}
    ]);
    let payloads = super::planned_sync_payloads(Some(&writes)).expect("payloads");
    assert_eq!(
        payloads["custom_extension_continuity"],
        "{\"items\": {\"second\": {\"status\": \"active\"}, \"first\": {\"status\": \"active\"}}, \"schema\": \"guard.custom-extension-continuity.v1\"}"
    );
    assert_eq!(payloads["custom_extension_continuity_local_removals"], "{}");
}

#[test]
fn resident_reallow_preserves_stored_continuity_item_order() {
    assert_eq!(
        super::stored_item_order(r#"{"items":{"zulu":{},"alpha":{}}}"#).expect("stored order"),
        vec!["zulu", "alpha"]
    );
    let active = json!({
        "items": {
            "alpha": {"status": "active"},
            "zulu": {"status": "active"}
        }
    });
    let stored_order = ["zulu".to_owned(), "missing".to_owned()];
    assert_eq!(
        super::active_item_order(&active, Some(&stored_order)),
        json!(["zulu", "alpha"])
    );
}
