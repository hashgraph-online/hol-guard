//! Keep the offline display out of the mutable Guard store and the live
//! Cloud actions access path. This is not an authorization or health check.

use std::io::Read;
use std::path::Path;
use std::time::Duration;

use rusqlite::types::ValueRef;
use rusqlite::{Connection, OpenFlags, OptionalExtension};
use serde::Deserialize;
use serde_json::{json, Map, Value};

pub(crate) const COMMAND: &str = "cloud-actions-offline-status";
pub(crate) const FEATURE: &str = "native-cloud-actions-offline-status-v1";
const SCHEMA: &str = "guard.cloud-actions.offline-status.v1";
const MAX_WIRE_BYTES: usize = 64 * 1024;
const INVALID: &str = "cloud_actions_offline_request_invalid";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    schema: String,
    guard_home: String,
    requested_workspace: Option<String>,
    checked_at: String,
    staging_setting: String,
}

fn timestamp_shape(value: &str) -> bool {
    value.len() == 20
        && value.bytes().enumerate().all(|(index, byte)| match index {
            4 | 7 => byte == b'-',
            10 => byte == b'T',
            13 | 16 => byte == b':',
            19 => byte == b'Z',
            _ => byte.is_ascii_digit(),
        })
}

/// Read and project one offline report. The result never echoes the local
/// request or storage payload, and nothing writes to stdout before it fits.
pub(crate) fn run_command(reader: impl Read) -> Result<Vec<u8>, String> {
    let mut raw = Vec::new();
    reader
        .take((MAX_WIRE_BYTES + 1) as u64)
        .read_to_end(&mut raw)
        .map_err(|_| INVALID.to_owned())?;
    if raw.len() > MAX_WIRE_BYTES {
        return Err("cloud_actions_offline_request_limit".to_owned());
    }
    let request: Request = serde_json::from_slice(&raw).map_err(|_| INVALID.to_owned())?;
    let home = Path::new(&request.guard_home);
    if request.schema != SCHEMA
        || !home.is_absolute()
        || request.guard_home.contains('\0')
        || !timestamp_shape(&request.checked_at)
    {
        return Err(INVALID.to_owned());
    }
    let saved = saved_display(home, |origin| {
        guard_command::cloud_actions_offline_display::saved_pairing_display_origin(
            origin,
            &request.staging_setting,
        )
    });
    let (message, fields) = render(
        saved,
        request.requested_workspace.as_deref(),
        &request.checked_at,
    );
    let answer = serde_json::to_vec(&json!({
        "schema": SCHEMA, "result": "report", "message": message, "fields": fields,
    }))
    .map_err(|_| "cloud_actions_offline_response_invalid".to_owned())?;
    if answer.len() <= MAX_WIRE_BYTES {
        return Ok(answer);
    }
    // A generic runtime or transport error is not evidence of a large legacy
    // report. Give the caller a distinct, bounded refusal for this case only.
    serde_json::to_vec(&json!({"schema": SCHEMA, "result": "output_limit"}))
        .map_err(|_| "cloud_actions_offline_response_invalid".to_owned())
}

const NOT_AVAILABLE: &str = "not_available_yet";
const OFFLINE_SERVICE: &str = "Not checked (--offline).";
const RECONNECT: &str = super::RECONNECT_COMMAND;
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

/// Complete message and machine-readable fields for the offline CLI only.
pub(super) fn render(
    saved: Option<SavedDisplay>,
    requested_workspace: Option<&str>,
    checked_at: &str,
) -> (String, Value) {
    let Some(saved) = saved else {
        return (
            format!("This computer is not connected to Guard Cloud. Run `{RECONNECT}`."),
            json!({"state": "not_paired", "accounts": NOT_AVAILABLE, "included_actions": NOT_AVAILABLE}),
        );
    };

    let workspace = saved
        .workspace
        .as_deref()
        .or_else(|| saved.summary.get("workspace_id").and_then(Value::as_str));
    let report = saved.summary["message"].as_str().unwrap_or_default();
    let workspace_display = workspace
        .filter(|value| !value.is_empty())
        .unwrap_or("not reported");
    let mut message = format!(
        "Guard Cloud: {}\nWorkspace: {workspace_display}\nCloud actions on this computer: {report}\nGuard Cloud service: {OFFLINE_SERVICE}\nIncluded actions: not available yet\nConnected accounts: not available yet",
        saved.origin,
    );
    let mut fields = json!({
        "cloud_url": saved.origin,
        "cloud_workspace": workspace,
        "cloud_actions": saved.summary["status"],
        "state": "paired",
        "checked_at": checked_at,
        "service": {"state": "not_checked", "message": OFFLINE_SERVICE},
        "included_actions": NOT_AVAILABLE,
        "accounts": NOT_AVAILABLE,
    });
    if let Some(requested) = requested_workspace {
        fields["workspace_matches"] = json!(workspace == Some(requested));
        if let Some(actual) = workspace.filter(|actual| *actual != requested) {
            message.push_str(&format!(
                "\nThis computer is connected to workspace {actual}. To use workspace {requested}, run `{RECONNECT} --cloud-workspace {requested}`."
            ));
        }
    }
    (message, fields)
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
    #[test]
    fn offline_display_is_complete_and_preserves_missing_workspace_and_mismatch_shapes() {
        let now = "2030-01-01T00:00:00Z";
        let (missing, fields) = render(None, Some("fixture"), now);
        assert_eq!(
            missing,
            "This computer is not connected to Guard Cloud. Run `hol-guard connect`."
        );
        assert_eq!(
            fields,
            json!({"state":"not_paired", "accounts":"not_available_yet", "included_actions":"not_available_yet"})
        );

        let saved = |workspace: Option<&str>, reported: Option<&str>| SavedDisplay {
            origin: "https://placeholder.example".to_owned(),
            workspace: workspace.map(str::to_owned),
            summary: super::super::offline_summary(Some(
                &json!({"status":"on", "workspace_id":reported}),
            )),
        };
        let (message, fields) = render(
            Some(saved(Some("saved"), Some("different"))),
            Some("wanted"),
            now,
        );
        assert_eq!(message, concat!(
            "Guard Cloud: https://placeholder.example\n",
            "Workspace: saved\n",
            "Cloud actions on this computer: Ready. Set up an AI tool with hol-guard cloud-actions ai-tools configure <ai-tool>.\n",
            "Guard Cloud service: Not checked (--offline).\n",
            "Included actions: not available yet\n",
            "Connected accounts: not available yet\n",
            "This computer is connected to workspace saved. To use workspace wanted, run `hol-guard connect --cloud-workspace wanted`.",
        ));
        assert_eq!(
            fields,
            json!({
                "cloud_url":"https://placeholder.example", "cloud_workspace":"saved", "cloud_actions":"on",
                "state":"paired", "checked_at":now,
                "service":{"state":"not_checked","message":"Not checked (--offline)."},
                "included_actions":"not_available_yet","accounts":"not_available_yet","workspace_matches":false,
            })
        );
        let (display, fields) = render(Some(saved(None, None)), Some("wanted"), now);
        assert!(display.contains("Workspace: not reported\n"));
        assert!(!display.contains("--cloud-workspace"));
        assert_eq!(fields["cloud_workspace"], Value::Null);
        assert_eq!(fields["workspace_matches"], false);

        let (_display, fields) = render(Some(saved(None, Some("hint"))), Some("hint"), now);
        assert_eq!(fields["cloud_workspace"], "hint");
        assert_eq!(fields["workspace_matches"], true);
        let (_display, fields) = render(Some(saved(None, Some("hint"))), None, now);
        assert!(fields.get("workspace_matches").is_none());
    }

    #[test]
    fn one_shot_protocol_checks_context_and_never_exposes_partial_or_private_rows() {
        let home = tempfile::tempdir().unwrap();
        fixture(
            home.path(),
            &[(
                SAVED_PAIRING,
                json!({"issuer":"https://placeholder.example", "client_id":"fixture-client",
                   "grant_id":"saved", "workspace_id":"selected", "private_field":"excluded"}),
            )],
        );
        let before = std::fs::read(home.path().join("guard.db")).unwrap();
        let fixture_wire = |guard_home: &Path, requested: Option<&str>| {
            json!({
            "schema":SCHEMA, "guard_home":guard_home, "requested_workspace":requested,
            "checked_at":"2030-01-01T00:00:00Z", "staging_setting":"https://placeholder.example|/points",
        }).to_string()
        };
        let local = fixture_wire(home.path(), Some("selected"));
        let answer = run_command(local.as_bytes()).unwrap();
        let text = std::str::from_utf8(&answer).unwrap();
        let decoded: Value = serde_json::from_slice(&answer).unwrap();
        assert_eq!(decoded["schema"], SCHEMA);
        assert_eq!(decoded["result"], "report");
        assert_eq!(decoded["fields"]["workspace_matches"], true);
        assert!(!text.contains(home.path().to_str().unwrap()));
        assert!(!text.contains("fixture-client"));
        assert!(!text.contains("excluded"));
        assert_eq!(std::fs::read(home.path().join("guard.db")).unwrap(), before);
        let relative = fixture_wire(Path::new("relative"), None);
        assert_eq!(run_command(relative.as_bytes()), Err(INVALID.to_owned()));
        let too_big_input = vec![b' '; MAX_WIRE_BYTES + 1];
        assert_eq!(
            run_command(too_big_input.as_slice()),
            Err("cloud_actions_offline_request_limit".to_owned())
        );

        let large = "x".repeat(MAX_WIRE_BYTES / 2);
        let oversized = fixture_wire(home.path(), Some(&large));
        assert!(oversized.len() < MAX_WIRE_BYTES);
        let answer = run_command(oversized.as_bytes()).unwrap();
        let decoded: Value = serde_json::from_slice(&answer).unwrap();
        assert_eq!(decoded, json!({"schema":SCHEMA, "result":"output_limit"}));
        assert!(!std::str::from_utf8(&answer).unwrap().contains("selected"));
        assert_eq!(std::fs::read(home.path().join("guard.db")).unwrap(), before);
    }
}
