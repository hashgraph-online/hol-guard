//! Session-scoped browser debugging ports (BP-T032).
//!
//! A browser launched with `--remote-debugging-port=N` (or Firefox's
//! `--start-debugger-server N`) answers on loopback port `N` with full control
//! of that browser: its pages, its cookies and every site it is signed in to.
//! The loopback readers already refuse the conventional debugger ports
//! (`9222`, `9229`), but a launch may name any port, and a port no service
//! claims by default is otherwise reachable as a dev server the agent chose.
//!
//! When a tool call names such a port, the port is recorded on a browser
//! session of the calling harness session in the native browser session store.
//! A later call in that harness session that names a loopback destination on a
//! recorded port is held for review, the same way a request to a listed admin
//! port is. Ports named in the same call count too.
//!
//! A tool call that is not a shell command, such as a browser driver asked to
//! open `http://127.0.0.1:9222/json`, is also held when it names a loopback
//! destination on a conventional debugger port. The shell route already
//! reviews those ports through its own admin-port screen.
//!
//! The overlay only raises: recording a port can never lift a decision, an
//! unreadable store leaves the verdict as it was, and the review keeps Allow
//! once and Always allow.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use guard_contracts::{BrowserProfileModeV1, GuardHookEnvelopeV2, PreToolResultV1};
use rusqlite::{Connection, OpenFlags};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::browser_session_store::{
    ensure_browser_session_schema, expire_harness_session, known_debugging_ports,
    prune_idle_browser_sessions, record_browser_session, BrowserSessionObservation,
    MAX_DEBUGGING_PORTS_PER_SESSION,
};
use crate::hook_evidence_store_gate::hold_storage_gate;
use crate::local_store_read::{open_read_only, table_exists, STORE_FILE_NAME};
use crate::policy_enforcement::ActionFloor;

const DEBUG_PORT_REVIEW: &str = "browser_debug_port";
const DEBUG_PORT_REASON: &str = "This reaches the debugging port of a browser launched earlier in \
     this session. That port controls the browser, its cookies and the sites it is signed in to.";
const CONVENTIONAL_PORT_REASON: &str =
    "This reaches a conventional debugger port (Chrome DevTools \
     or the Node inspector). Whatever answers there can be driven through it.";
const SATURATED_REASON: &str = "This session named more browser debugging ports than Guard \
     tracks, so every loopback port in it is treated as one. A debugging port controls the \
     browser, its cookies and the sites it is signed in to.";
/// Destinations read per call; the debugging port check needs only loopback ones.
const MAX_TARGETS: usize = 64;
/// The driver identity of a browser launched from a shell command.
const SHELL_LAUNCH_DRIVER: &str = "shell-launch";
/// Flags that open a browser's debugging protocol on a loopback port.
const DEBUG_PORT_FLAGS: [&str; 2] = ["remote-debugging-port", "start-debugger-server"];
/// Chrome DevTools and the Node inspector. Either one controls what it serves.
const CONVENTIONAL_DEBUG_PORTS: [u16; 2] = [9222, 9229];
const SESSIONS_TABLE: &str = "guard_browser_sessions";
const WRITE_BUSY_TIMEOUT: Duration = Duration::from_millis(250);

/// Whether `reason_code` is this overlay's review. It matched a port a launch
/// in this harness session named, so it holds the hook verdict at review.
pub(crate) fn is_review_finding(reason_code: &str) -> bool {
    reason_code == DEBUG_PORT_REVIEW
}

pub(crate) fn apply_to_envelope(
    envelope: &GuardHookEnvelopeV2,
    harness: &str,
    result: PreToolResultV1,
) -> PreToolResultV1 {
    apply(
        Path::new(&envelope.source.guard_home),
        harness,
        &envelope.raw_payload,
        now_unix(),
        result,
    )
}

/// Records the debugging ports the call names, then raises the result to a
/// review when the call reaches a loopback port a launch in this harness
/// session named, or a tool call reaches a conventional debugger port.
pub(crate) fn apply(
    guard_home: &Path,
    harness: &str,
    payload: &Value,
    now_unix: i64,
    result: PreToolResultV1,
) -> PreToolResultV1 {
    if result.action.event == "UserPromptSubmit" {
        return result;
    }
    let harness_session = harness_session_digest(harness, payload);
    let command = command_text(payload);
    // Cursor's MCP hook carries the server's launch line as its command. That line starts the
    // server; it is not what this call runs, so only the tool's own arguments say where it goes.
    let mcp_launch = is_cursor_mcp_call(payload);
    let shell_command = command.as_deref().filter(|_| !mcp_launch);
    let (launched, overflowed) = command
        .as_deref()
        .map(debugging_ports_in)
        .unwrap_or_default();
    let recorded_launch = harness_session.as_deref().is_none_or(|session| {
        launched.is_empty() || record(guard_home, harness, session, &launched, now_unix)
    });
    if result.minimum_action == "block" {
        return result;
    }
    const UNAVAILABLE_REASON: &str =
        "Guard could not verify the browser debugging port records for this session.";
    if !recorded_launch {
        return raise(result, UNAVAILABLE_REASON);
    }
    let tool_arguments;
    let targets_from = if mcp_launch {
        tool_arguments = serde_json::json!({"tool_input": payload.get("tool_input")});
        &tool_arguments
    } else {
        payload
    };
    let mut reached: Vec<u16> =
        guard_command::pretool::generic::network_targets(targets_from, MAX_TARGETS)
            .iter()
            .filter_map(|target| loopback_port(target))
            .collect();
    if let Some(command) = shell_command {
        reached.extend(schemeless_loopback_ports(command));
    }
    if reached.is_empty() {
        return result;
    }
    let recorded = match harness_session.as_deref() {
        Some(session) => match recorded_ports(guard_home, harness, session, now_unix) {
            Some(ports) => ports,
            None => return raise(result, UNAVAILABLE_REASON),
        },
        None => Vec::new(),
    };
    // A session that named more ports than the store keeps may have dropped the one the browser
    // listens on, so every loopback port in it is held rather than the overflow being missed.
    if overflowed || recorded.len() >= MAX_DEBUGGING_PORTS_PER_SESSION {
        // Driving a saturated session keeps it alive too, so the hold does not lapse while the
        // browser on the unrecorded port is still in use.
        if let Some(harness_session) = harness_session.as_deref() {
            record(guard_home, harness, harness_session, &reached, now_unix);
        }
        return raise(result, SATURATED_REASON);
    }
    let matched: Vec<u16> = reached
        .iter()
        .copied()
        .filter(|port| recorded.contains(port) || launched.contains(port))
        .collect();
    if !matched.is_empty() {
        // Driving the browser keeps its session alive: refresh the recorded port.
        if let Some(harness_session) = harness_session.as_deref() {
            record(guard_home, harness, harness_session, &matched, now_unix);
        }
        return raise(result, DEBUG_PORT_REASON);
    }
    if shell_command.is_none()
        && reached
            .iter()
            .any(|port| CONVENTIONAL_DEBUG_PORTS.contains(port))
    {
        return raise(result, CONVENTIONAL_PORT_REASON);
    }
    result
}

/// Whether the payload is Cursor's `beforeMCPExecution`, as sent or as the bridge relabels it.
fn is_cursor_mcp_call(payload: &Value) -> bool {
    ["hook_event_name", "cursor_source_hook_event"]
        .iter()
        .any(|key| payload.get(*key).and_then(Value::as_str) == Some("beforeMCPExecution"))
}

/// The harness session the call belongs to, read from the keys that harness
/// names its session with (Cursor's is `conversation_id`). A call without one
/// has no session to scope a port to, so nothing is recorded or matched
/// against the store.
pub(crate) fn harness_session_digest(harness: &str, payload: &Value) -> Option<String> {
    let session = crate::edge::session_identity_keys(harness)
        .iter()
        .find_map(|key| payload.get(*key).and_then(Value::as_str))
        .map(str::trim)
        .filter(|session| !session.is_empty())?;
    Some(hex_digest(&format!("{harness}\0{session}")))
}

pub(crate) fn hex_digest(text: &str) -> String {
    hex::encode(Sha256::digest(text.as_bytes()))
}

fn command_text(payload: &Value) -> Option<String> {
    guard_command::pretool::generic::extract_untrusted_command_context(payload)
        .ok()
        .and_then(|context| context.command)
}

/// Words of the command text. Shell grouping, substitution and redirection
/// characters end a word as separators do, so `(curl localhost:9333)` and
/// `x=$(curl localhost:9333)` still name `localhost:9333` on its own.
fn command_words(command: &str) -> Vec<&str> {
    command
        .split(|character: char| {
            character.is_whitespace()
                || matches!(
                    character,
                    ';' | '&' | '|' | '(' | ')' | '{' | '}' | '<' | '>' | '`'
                )
        })
        .map(|word| word.trim_matches(|character| matches!(character, '"' | '\'' | '`')))
        .filter(|word| !word.is_empty())
        .collect()
}

/// Loopback ports named without a scheme, such as `curl 127.0.0.1:9333/json`,
/// which curl reads as `http://`.
fn schemeless_loopback_ports(command: &str) -> Vec<u16> {
    command_words(command)
        .into_iter()
        .filter(|word| !word.contains("://") && !word.starts_with('-') && word.contains(':'))
        .filter_map(|word| loopback_port(&format!("http://{word}")))
        .take(MAX_TARGETS)
        .collect()
}

/// Debugging ports the command text names, without duplicates, and whether it
/// named more than a session keeps. Port `0` asks the browser to pick one,
/// which no later request can be matched against, so it is skipped.
pub(crate) fn debugging_ports_in(command: &str) -> (Vec<u16>, bool) {
    let words = command_words(command);
    let mut ports = Vec::new();
    let mut overflowed = false;
    for (index, word) in words.iter().enumerate() {
        let flag = word.trim_start_matches('-');
        if flag.len() == word.len() {
            continue;
        }
        let (name, value) = match flag.split_once('=') {
            Some((name, value)) => (name, Some(value)),
            None => (flag, words.get(index + 1).copied()),
        };
        if !DEBUG_PORT_FLAGS
            .iter()
            .any(|known| name.eq_ignore_ascii_case(known))
        {
            continue;
        }
        // Firefox's debugger server also takes `ws:PORT` and `HOST:PORT`; the
        // port is the last part either way.
        let port = value
            .map(|value| value.trim_matches(|character| matches!(character, '"' | '\'')))
            .and_then(|value| value.rsplit(':').next())
            .and_then(|value| value.parse::<u16>().ok())
            .filter(|port| *port != 0);
        if let Some(port) = port {
            if ports.contains(&port) {
                continue;
            }
            if ports.len() < MAX_DEBUGGING_PORTS_PER_SESSION {
                ports.push(port);
            } else {
                overflowed = true;
            }
        }
    }
    (ports, overflowed)
}

/// The port of a destination on this machine, or `None` for any other host.
pub(crate) fn loopback_port(target: &str) -> Option<u16> {
    let (scheme, rest) = target.split_once("://")?;
    let end = rest.find(['/', '\\', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..end];
    let host_port = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    let (host, port) = match host_port.strip_prefix('[') {
        Some(bracketed) => {
            let (host, after) = bracketed.split_once(']')?;
            (host, after.strip_prefix(':'))
        }
        None => match host_port.rsplit_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (host_port, None),
        },
    };
    if !loopback_host(&host.trim_end_matches('.').to_ascii_lowercase()) {
        return None;
    }
    match port {
        Some(port) => port.parse::<u16>().ok().filter(|port| *port != 0),
        None => match scheme.to_ascii_lowercase().as_str() {
            "http" | "ws" => Some(80),
            "https" | "wss" => Some(443),
            _ => None,
        },
    }
}

fn loopback_host(host: &str) -> bool {
    host == "localhost"
        || host.ends_with(".localhost")
        || lenient_ipv4(host)
            .is_some_and(|address| address.is_loopback() || address.is_unspecified())
        || host.parse::<Ipv6Addr>().is_ok_and(|address| {
            address.is_loopback()
                || address.is_unspecified()
                || address
                    .to_ipv4_mapped()
                    .is_some_and(|mapped| mapped.is_loopback() || mapped.is_unspecified())
        })
}

/// An IPv4 address in any spelling curl and browsers accept: one to four
/// parts, each decimal, `0x` hex or `0`-prefixed octal, the last part filling
/// the remaining bytes (`127.1`, `2130706433`, `0x7f.0.0.1`, `0177.0.0.1`).
fn lenient_ipv4(host: &str) -> Option<Ipv4Addr> {
    let parts: Vec<&str> = host.split('.').collect();
    if parts.is_empty() || parts.len() > 4 {
        return None;
    }
    let mut values = Vec::with_capacity(parts.len());
    for part in &parts {
        let (digits, radix) =
            if let Some(hex) = part.strip_prefix("0x").or_else(|| part.strip_prefix("0X")) {
                (hex, 16)
            } else if part.len() > 1 && part.starts_with('0') {
                (&part[1..], 8)
            } else {
                (*part, 10)
            };
        if (digits.is_empty() && radix != 16)
            || !digits.bytes().all(|byte| byte.is_ascii_hexdigit())
        {
            return None;
        }
        let value = if digits.is_empty() {
            0
        } else {
            u32::from_str_radix(digits, radix).ok()?
        };
        values.push(value);
    }
    let (last, leading) = values.split_last()?;
    if leading.iter().any(|value| *value > 255) {
        return None;
    }
    let remaining_bits = 8 * (4 - leading.len() as u32);
    if remaining_bits < 32 && u64::from(*last) >= 1u64 << remaining_bits {
        return None;
    }
    let mut address = u64::from(*last);
    for (index, value) in leading.iter().enumerate() {
        address |= u64::from(*value) << (24 - 8 * index as u32);
    }
    u32::try_from(address).ok().map(Ipv4Addr::from)
}

/// Records each port on the harness session's shell-launched browser. Sessions
/// idle past the bound are dropped first, so the table stays bounded without a
/// separate sweeper. A store that cannot be opened or written records nothing;
/// the call is judged on the ports it names itself.
fn record(
    guard_home: &Path,
    harness: &str,
    harness_session: &str,
    ports: &[u16],
    now_unix: i64,
) -> bool {
    let Ok(_gate) = hold_storage_gate(guard_home, Duration::ZERO) else {
        return false;
    };
    let Ok(connection) = Connection::open(guard_home.join(STORE_FILE_NAME)) else {
        return false;
    };
    if connection.busy_timeout(WRITE_BUSY_TIMEOUT).is_err()
        || ensure_browser_session_schema(&connection).is_err()
    {
        return false;
    }
    let _ = prune_idle_browser_sessions(&connection, now_unix);
    let session_digest = hex_digest(&format!("{SHELL_LAUNCH_DRIVER}\0{harness_session}"));
    let driver_identity_hash = hex_digest(SHELL_LAUNCH_DRIVER);
    ports.iter().all(|port| {
        record_browser_session(
            &connection,
            &BrowserSessionObservation {
                session_digest: &session_digest,
                harness,
                harness_session_digest: harness_session,
                driver_identity_hash: &driver_identity_hash,
                profile_mode: BrowserProfileModeV1::RemoteDebugging,
                origin: None,
                debugging_port: Some(*port),
                now_unix,
            },
        )
        .is_ok()
    })
}

/// Ends the harness session's browser sessions when `compact_event` (the lifecycle event name,
/// lowercased without `_` or `-`) reports the session ended.
pub(crate) fn on_lifecycle_event(
    compact_event: &str,
    guard_home: &str,
    harness: &str,
    payload: &serde_json::Map<String, Value>,
) {
    if compact_event == "sessionend" {
        end_harness_session(
            Path::new(guard_home),
            harness,
            &Value::Object(payload.clone()),
        );
    }
}

/// Drops the browser sessions of the harness session `payload` names, once the harness reports
/// that session ended (BP-T040). The idle bound still drops a session whose end Guard never hears.
/// A store with no browser session table has nothing to drop, and none is created for it.
pub(crate) fn end_harness_session(guard_home: &Path, harness: &str, payload: &Value) -> usize {
    let Some(harness_session) = harness_session_digest(harness, payload) else {
        return 0;
    };
    let Ok(_gate) = hold_storage_gate(guard_home, Duration::ZERO) else {
        return 0;
    };
    let store = guard_home.join(STORE_FILE_NAME);
    let has_sessions = open_read_only(&store)
        .ok()
        .flatten()
        .is_some_and(|connection| table_exists(&connection, SESSIONS_TABLE).unwrap_or(false));
    if !has_sessions {
        return 0;
    }
    let Ok(connection) = Connection::open_with_flags(&store, OpenFlags::SQLITE_OPEN_READ_WRITE)
    else {
        return 0;
    };
    if connection.busy_timeout(WRITE_BUSY_TIMEOUT).is_err() {
        return 0;
    }
    expire_harness_session(&connection, harness, &harness_session).unwrap_or(0)
}

fn recorded_ports(
    guard_home: &Path,
    harness: &str,
    harness_session: &str,
    now_unix: i64,
) -> Option<Vec<u16>> {
    let _gate = hold_storage_gate(guard_home, Duration::ZERO).ok()?;
    let Some(connection) = open_read_only(&guard_home.join(STORE_FILE_NAME)).ok()? else {
        return Some(Vec::new());
    };
    if !table_exists(&connection, SESSIONS_TABLE).ok()? {
        return Some(Vec::new());
    }
    known_debugging_ports(&connection, harness, harness_session, now_unix).ok()
}

fn raise(mut result: PreToolResultV1, reason: &str) -> PreToolResultV1 {
    let (Some(minimum), Some(policy)) = (
        ActionFloor::parse(&result.minimum_action),
        ActionFloor::parse(&result.policy_action),
    ) else {
        return result;
    };
    if minimum > ActionFloor::Review {
        return result;
    }
    if minimum < ActionFloor::Review {
        result.minimum_action = "review".into();
        result.decision = "deny".into();
    }
    if policy < ActionFloor::Review {
        result.policy_action = "review".into();
    }
    result.explicitly_benign = false;
    result.reason_code = DEBUG_PORT_REVIEW.into();
    result.reason = reason.into();
    result
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| i64::try_from(elapsed.as_secs()).ok())
        .unwrap_or(0)
}

#[cfg(test)]
#[path = "browser_debug_ports_tests.rs"]
mod tests;
