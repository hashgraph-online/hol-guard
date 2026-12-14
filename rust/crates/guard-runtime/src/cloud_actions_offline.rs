//! Keep the offline display out of the mutable Guard store and the live
//! Cloud actions access path. This is not an authorization or health check.

use std::path::Path;
use std::time::Duration;

use rusqlite::types::ValueRef;
use rusqlite::{Connection, OpenFlags, OptionalExtension};
use serde_json::{Map, Value};

const SAVED_PAIRING: &str = "oauth_local_credentials";
const SAVED_CHOICE_PREFIX: &str = "cloud_actions_connect:";

#[derive(Debug)]
pub(super) struct SavedDisplay {
    pub(super) origin: String,
    pub(super) workspace: Option<String>,
    pub(super) summary: Value,
}

fn saved_payload(
    connection: &Connection,
    key: &str,
) -> rusqlite::Result<Option<Map<String, Value>>> {
    let row = connection
        .query_row(
            "select payload_json from sync_state where state_key = ?",
            [key],
            |row| {
                let cell = row.get_ref(0)?;
                let ValueRef::Text(_) = cell else {
                    return Ok(None);
                };
                let text: String = row.get(0)?;
                Ok(serde_json::from_str::<Map<String, Value>>(&text).ok())
            },
        )
        .optional()?;
    Ok(row.flatten())
}

fn nonempty_string<'a>(payload: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
    payload.get(key)?.as_str().filter(|s| !s.is_empty())
}

/// The caller supplies the same allowlisted normalization as its offline CLI
/// and the saved-only result never returns raw pairing records or tokens.
pub(super) fn saved_display(
    guard_home: &Path,
    resolve_origin: impl FnOnce(&str) -> Option<String>,
) -> Option<SavedDisplay> {
    let path = guard_home.join("guard.db");
    if !path.is_file() {
        return None;
    }
    let db_path = path.canonicalize().ok()?;
    let connection = Connection::open_with_flags(db_path, OpenFlags::SQLITE_OPEN_READ_ONLY).ok()?;
    connection.busy_timeout(Duration::from_secs(1)).ok()?;

    let pairing = saved_payload(&connection, SAVED_PAIRING).ok()??;
    let stored = match nonempty_string(&pairing, "grant_id") {
        Some(grant) => saved_payload(&connection, &format!("{SAVED_CHOICE_PREFIX}{grant}")).ok()?,
        None => None,
    };
    drop(connection);
    nonempty_string(&pairing, "client_id")?;
    let origin = resolve_origin(nonempty_string(&pairing, "issuer")?)?;
    let workspace = nonempty_string(&pairing, "workspace_id").map(str::to_lowercase);

    let summary = super::offline_summary(stored.map(Value::Object).as_ref());
    Some(SavedDisplay {
        origin,
        workspace,
        summary,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn fixture(home: &Path, rows: &[(&str, Value)]) {
        let db = Connection::open(home.join("guard.db")).unwrap();
        db.execute(
            "create table sync_state (state_key text primary key, payload_json text not null)",
            [],
        )
        .unwrap();
        for (key, payload) in rows {
            db.execute(
                "insert into sync_state values (?, ?)",
                (key, payload.to_string()),
            )
            .unwrap();
        }
    }

    fn origin(issuer: &str) -> Option<String> {
        (issuer == "https://placeholder.example").then(|| issuer.to_owned())
    }

    #[test]
    fn saved_offline_display_does_not_create_or_mutate_a_store() {
        let home = tempfile::tempdir().unwrap();
        assert!(saved_display(home.path(), origin).is_none());
        assert!(home.path().read_dir().unwrap().next().is_none());

        fixture(
            home.path(),
            &[
                (
                    SAVED_PAIRING,
                    json!({"issuer": "https://placeholder.example", "client_id": "fixture-client", "workspace_id": "MiXeD", "grant_id": "current", "sentinel_private_field": "not for display"}),
                ),
                (
                    "cloud_actions_connect:previous",
                    json!({"status":"off", "workspace_id":"stale"}),
                ),
                (
                    "cloud_actions_connect:current",
                    json!({"status":"on", "workspace_id":"  selected  "}),
                ),
            ],
        );
        let path = home.path().join("guard.db");
        let before = std::fs::read(&path).unwrap();
        let result = saved_display(home.path(), origin).unwrap();
        assert_eq!(result.origin, "https://placeholder.example");
        assert_eq!(result.workspace.as_deref(), Some("mixed"));
        assert_eq!(result.summary["status"], "on");
        assert_eq!(result.summary["workspace_id"], "selected");
        assert!(!result.summary.to_string().contains("not for display"));
        assert_eq!(std::fs::read(&path).unwrap(), before);
        assert_eq!(home.path().read_dir().unwrap().count(), 1);
    }

    #[test]
    fn saved_choice_is_only_for_the_saved_grant_and_does_not_make_a_pairing_valid() {
        let home = tempfile::tempdir().unwrap();
        fixture(
            home.path(),
            &[
                (
                    SAVED_PAIRING,
                    json!({"issuer":"https://placeholder.example", "client_id":"fixture-client", "grant_id": "missing"}),
                ),
                (
                    "cloud_actions_connect:previous",
                    json!({"status":"on", "workspace_id":"stale"}),
                ),
            ],
        );
        let result = saved_display(home.path(), origin).unwrap();
        assert_eq!(result.summary["status"], "unknown");
        assert_eq!(result.workspace, None);
        assert!(saved_display(home.path(), |_| None).is_none());
    }

    #[test]
    fn offline_reader_sees_committed_wal_rows_without_checkpointing() {
        let parent = tempfile::tempdir().unwrap();
        let home = parent.path().join("examples #1");
        std::fs::create_dir(&home).unwrap();
        let path = home.join("guard.db");
        let writer = Connection::open(&path).unwrap();
        writer
            .execute_batch(
                "pragma journal_mode=wal; pragma wal_autocheckpoint=0;
             create table sync_state (state_key text primary key, payload_json text not null);",
            )
            .unwrap();
        let pairing = json!({
            "issuer":"https://placeholder.example", "client_id":"fixture-client",
            "workspace_id":"FiXtUrE", "grant_id":"saved",
        });
        writer
            .execute(
                "insert into sync_state values (?, ?)",
                (SAVED_PAIRING, pairing.to_string()),
            )
            .unwrap();
        // An invalid saved choice must not hide the valid pairing.
        writer
            .execute(
                "insert into sync_state values (?, ?)",
                ("cloud_actions_connect:saved", "[]"),
            )
            .unwrap();
        let wal = home.join("guard.db-wal");
        let before_db = std::fs::read(&path).unwrap();
        let before_wal = std::fs::read(&wal).unwrap();
        let result = saved_display(&home, origin).unwrap();
        assert_eq!(result.workspace.as_deref(), Some("fixture"));
        assert_eq!(result.summary["status"], "unknown");
        assert_eq!(std::fs::read(&path).unwrap(), before_db);
        assert_eq!(std::fs::read(&wal).unwrap(), before_wal);
    }
}
