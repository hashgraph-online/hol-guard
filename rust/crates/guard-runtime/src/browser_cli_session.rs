//! The browser a command-line driver's commands drive (BPN-T087, PRD D1).
//!
//! `playwright-cli` and `agent-browser` start a browser with one command and act on it with later
//! ones, so a click does not say whose browser it is in. Guard keeps what the starting command
//! said, under the harness session, the tool and the tool's own session name. The store keeps the
//! riskier of two sightings, so a session that once took over the person's browser stays marked.
//! That mark is also kept for the tool and session name alone, because the browser these tools
//! left open outlives the agent session that opened it.
//!
//! A session Guard saw no start for, a launch option it cannot read, and a settings file of the
//! tool, which may name any browser, all leave the browser unknown. An unknown browser is never
//! treated as a fresh one, so its calls ask.

use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use guard_command::browser_cli_driver::{CliBrowserCall, CliDriver, CliLaunch};
use guard_command::hook_adapter_browser::ServerLaunch;
use guard_contracts::BrowserProfileModeV1;
use rusqlite::Connection;
use serde_json::Value;

use crate::browser_debug_ports::{harness_session_digest, hex_digest};
use crate::browser_session_store::{
    browser_session, ensure_browser_session_schema, prune_idle_browser_sessions,
    record_browser_session, BrowserSessionObservation,
};
use crate::guard_paths::expanduser;
use crate::hook_evidence_store_gate::{hold_storage_gate, StorageGateHold};
use crate::local_store_read::{open_read_only, table_exists, STORE_FILE_NAME};

const DOMAIN: &str = "hol-guard.cli-browser-session.v1";
/// The rows that belong to no harness session.
const ANY_SESSION: &str = "any";
const SESSIONS_TABLE: &str = "guard_browser_sessions";
/// The names a shell tool gives the folder its command runs in.
const FOLDER_FIELDS: [&str; 4] = ["workdir", "cwd", "working_directory", "workingDirectory"];
const BUSY_TIMEOUT: Duration = Duration::from_millis(250);
/// The package the matched driver profile names for the tools these commands are read as.
const PROFILE_PACKAGE: &str = "@playwright/mcp";

/// Whether the browser `call` drives is the person's own, a fresh one, or not known.
pub(crate) fn profile_mode(
    guard_home: &Path,
    harness: &str,
    payload: &Value,
    cwd: Option<&str>,
    home_dir: Option<&str>,
    call: &CliBrowserCall,
) -> BrowserProfileModeV1 {
    if call.launch == CliLaunch::Own {
        return BrowserProfileModeV1::Shared;
    }
    let stored = open_read_only(&guard_home.join(STORE_FILE_NAME))
        .ok()
        .flatten()
        .filter(|connection| table_exists(connection, SESSIONS_TABLE).unwrap_or(false));
    let mode = |digest: &str| {
        let session = browser_session(stored.as_ref()?, digest, now_unix()).ok()??;
        Some(session.profile_mode)
    };
    if mode(&row_digest(call, ANY_SESSION)) == Some(BrowserProfileModeV1::Shared) {
        return BrowserProfileModeV1::Shared;
    }
    let known = harness_session_digest(harness, payload)
        .and_then(|session| mode(&row_digest(call, &session)))
        .unwrap_or(match call.launch {
            CliLaunch::Throwaway => BrowserProfileModeV1::Isolated,
            CliLaunch::Kept => BrowserProfileModeV1::Dedicated,
            _ => BrowserProfileModeV1::Unknown,
        });
    let settled = call.launch != CliLaunch::Unread && !settings_file(call.driver, cwd, home_dir);
    match known {
        BrowserProfileModeV1::Isolated | BrowserProfileModeV1::Dedicated if !settled => {
            BrowserProfileModeV1::Unknown
        }
        known => known,
    }
}

/// The launch the driver profile reads for a browser in `mode`, as if a Playwright MCP server had
/// been started that way. `None` for a browser Guard does not know.
pub(crate) fn launch(mode: BrowserProfileModeV1) -> Option<ServerLaunch> {
    let args = match mode {
        BrowserProfileModeV1::Isolated => vec!["--isolated".to_owned()],
        BrowserProfileModeV1::Dedicated => Vec::new(),
        BrowserProfileModeV1::Shared | BrowserProfileModeV1::RemoteDebugging => {
            vec!["--extension".to_owned()]
        }
        BrowserProfileModeV1::Unknown => return None,
    };
    Some(ServerLaunch {
        package: PROFILE_PACKAGE.to_owned(),
        version: None,
        args,
    })
}

/// Records, before `call` is judged, a command that takes over the person's browser or starts one
/// Guard cannot read. `false` when that failed: a later command would then look like it drives a
/// fresh browser. A command that uses a browser already open keeps its row from going idle.
pub(crate) fn note_before(
    guard_home: &Path,
    harness: &str,
    payload: &Value,
    call: &CliBrowserCall,
) -> bool {
    match call.launch {
        CliLaunch::Own => keep(
            guard_home,
            harness,
            payload,
            call,
            BrowserProfileModeV1::Shared,
        ),
        CliLaunch::Unread => keep(
            guard_home,
            harness,
            payload,
            call,
            BrowserProfileModeV1::Unknown,
        ),
        CliLaunch::Continues => {
            touch(guard_home, harness, payload, call);
            true
        }
        CliLaunch::Throwaway | CliLaunch::Kept => true,
    }
}

/// Records that `call`, which Guard let run, started a browser of the tool's own. One that was
/// held started nothing. When this fails the browser stays unknown and its calls ask.
pub(crate) fn note_started(
    guard_home: &Path,
    harness: &str,
    payload: &Value,
    call: &CliBrowserCall,
) {
    let mode = match call.launch {
        CliLaunch::Throwaway => BrowserProfileModeV1::Isolated,
        CliLaunch::Kept => BrowserProfileModeV1::Dedicated,
        _ => return,
    };
    keep(guard_home, harness, payload, call, mode);
}

fn keep(
    guard_home: &Path,
    harness: &str,
    payload: &Value,
    call: &CliBrowserCall,
    mode: BrowserProfileModeV1,
) -> bool {
    let session = harness_session_digest(harness, payload);
    let Some((_gate, connection)) = writable(guard_home) else {
        return false;
    };
    let now = now_unix();
    let _ = prune_idle_browser_sessions(&connection, now);
    let session_kept =
        session.is_none_or(|session| record(&connection, harness, call, &session, mode, now));
    let mark_kept = mode != BrowserProfileModeV1::Shared
        || record(&connection, ANY_SESSION, call, ANY_SESSION, mode, now);
    session_kept && mark_kept
}

/// Moves the rows a later command relies on forward, so a browser in use does not go idle.
fn touch(guard_home: &Path, harness: &str, payload: &Value, call: &CliBrowserCall) {
    let Some((_gate, connection)) = writable(guard_home) else {
        return;
    };
    let now = now_unix();
    let mut rows = vec![(ANY_SESSION, ANY_SESSION.to_owned())];
    rows.extend(harness_session_digest(harness, payload).map(|session| (harness, session)));
    for (harness, session) in rows {
        if let Ok(Some(known)) = browser_session(&connection, &row_digest(call, &session), now) {
            record(
                &connection,
                harness,
                call,
                &session,
                known.profile_mode,
                now,
            );
        }
    }
}

fn record(
    connection: &Connection,
    harness: &str,
    call: &CliBrowserCall,
    session: &str,
    mode: BrowserProfileModeV1,
    now_unix: i64,
) -> bool {
    let harness_session = if session == ANY_SESSION {
        hex_digest(&format!("{DOMAIN}\0{ANY_SESSION}"))
    } else {
        session.to_owned()
    };
    record_browser_session(
        connection,
        &BrowserSessionObservation {
            session_digest: &row_digest(call, session),
            harness,
            harness_session_digest: &harness_session,
            driver_identity_hash: &hex_digest(call.driver.program()),
            profile_mode: mode,
            origin: None,
            debugging_port: None,
            now_unix,
        },
    )
    .is_ok()
}

fn row_digest(call: &CliBrowserCall, session: &str) -> String {
    hex_digest(&format!(
        "{DOMAIN}\0{}\0{}\0{session}",
        call.driver.program(),
        call.session.as_deref().unwrap_or("default"),
    ))
}

/// The folder the command in `payload` runs in: the one its shell tool names, read from the
/// session's `cwd`, or `cwd` itself. `None` when the named one cannot be read.
pub(crate) fn command_folder(
    payload: &Value,
    cwd: Option<&str>,
    home_dir: Option<&str>,
) -> Option<String> {
    let input = payload
        .get("tool_input")
        .or_else(|| payload.get("toolInput"));
    let mut named = FOLDER_FIELDS
        .iter()
        .filter_map(|name| input?.get(*name))
        .filter(|folder| !folder.is_null());
    let Some(folder) = named.next() else {
        return cwd.map(str::to_owned);
    };
    // Two names for the folder leave Guard unsure which one the tool uses.
    if named.next().is_some() {
        return None;
    }
    let folder = folder.as_str().map(str::trim)?;
    if folder.is_empty() {
        return cwd.map(str::to_owned);
    }
    let folder = if folder.starts_with('~') {
        expanduser(folder, home_dir?).ok()?
    } else {
        folder.to_owned()
    };
    if Path::new(&folder).is_absolute() {
        return Some(folder);
    }
    let joined = Path::new(cwd?).join(folder);
    joined.to_str().map(str::to_owned)
}

/// Whether the tool reads a settings file here. A folder Guard does not know counts as one.
fn settings_file(driver: CliDriver, cwd: Option<&str>, home_dir: Option<&str>) -> bool {
    let present = |folder: Option<&str>, file: &str| {
        folder
            .filter(|folder| !folder.trim().is_empty())
            .is_none_or(|folder| Path::new(folder).join(file).try_exists().unwrap_or(true))
    };
    match driver {
        CliDriver::PlaywrightCli => {
            present(cwd, ".playwright/cli.config.json")
                || present(home_dir, ".playwright/cli.config.json")
        }
        CliDriver::AgentBrowser => {
            present(cwd, "agent-browser.json") || present(home_dir, ".agent-browser/config.json")
        }
    }
}

/// The store to write, with the gate that keeps maintenance out while it is written.
fn writable(guard_home: &Path) -> Option<(StorageGateHold, Connection)> {
    let gate = hold_storage_gate(guard_home, BUSY_TIMEOUT).ok()?;
    let connection = Connection::open(guard_home.join(STORE_FILE_NAME)).ok()?;
    connection.busy_timeout(BUSY_TIMEOUT).ok()?;
    ensure_browser_session_schema(&connection).ok()?;
    Some((gate, connection))
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| {
            i64::try_from(elapsed.as_secs()).unwrap_or(i64::MAX)
        })
}

#[cfg(test)]
#[path = "browser_cli_session_tests.rs"]
mod tests;
