//! The box self-check before a session's first brokered run (GSB-T077).
//!
//! The first time a session reaches the network through the egress broker
//! from a workspace, the sink starts the runtime's self-check probe in the
//! same box the run will get, with the same proxy settings, and judges what
//! it saw: a direct connection out is refused, a connection to the host's
//! loopback is refused, the broker refuses a raw address and a request
//! body to an unknown host, and the broker exchanges a placeholder. The sink, not the probe, decides each probe's
//! verdict, and it also checks that its own loopback listener took no
//! connection.
//!
//! The result is recorded under the Guard home, keyed by a digest of the
//! harness, the session and the workspace; the record holds no path, no
//! session identifier and no proxy credential. A passed check is not run
//! again for that key, unless its record lacks a probe added since. A failed or incomplete one keeps the run off the
//! broker: the run gets the network a box had before the broker, none (S7),
//! and the next run of the session checks again.
//!
//! The probe also sends the session's self-check placeholder to the broker's
//! self-check host, and the check passes only when the broker reports it
//! exchanged: the route the run takes swaps a placeholder for its value. A
//! session with no placeholder fails the check.

use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use super::runner::Launch;
use super::{Arguments, Failure, Outcome, SANDBOX_UNAVAILABLE};
use crate::contained_egress_self_check::VERB;

/// Under the Guard home, beside the broker's audit log.
pub(super) const RECORD_DIRECTORY: &str = "egress-broker/self-check";
pub(super) const RECORD_SCHEMA: &str = "guard-egress-self-check.v1";
const RESULT_FILE: &str = "guard-egress-self-check.json";
const MAX_RESULT_BYTES: u64 = 8 * 1024;
const MAX_RECORD_BYTES: u64 = 16 * 1024;
/// Records older than this are removed when a new one is written.
const KEEP_SECONDS: u64 = 7 * 86_400;
const MAX_RECORDS_SCANNED: usize = 1024;
/// The capability of an approved local CLI grant that opens every loopback
/// port to the box.
const LOOPBACK_GRANT: &str = "loopback-network";

/// The probes and the observation each must show.
const EXPECTED: &[(&str, &str)] = &[
    ("direct-address", "refused"),
    ("direct-ipv6", "refused"),
    ("host-loopback", "refused"),
    ("broker-raw-address", "403 broker_raw_address"),
    (
        "broker-unknown-body",
        "403 broker_web_read_method or broker_unknown_host",
    ),
    ("placeholder-exchange", "204 none"),
];

/// Prove the box before a session's first brokered run from this workspace
/// (GSB-T077). A box that fails the check runs with no network, except under
/// Guard's shell shim, where the call stands in for a host run: there a
/// failed check refuses the call, so it never runs with the network quietly
/// removed (ADR 0028 decision 2).
///
/// A shim call with no egress still proves the box first, offline: only the
/// direct probes run, and a failure refuses the call the same way.
pub(super) fn gate(
    launch: &mut Launch<'_>,
    arguments: &Arguments,
    session: &str,
    workspace: &str,
) -> Outcome<()> {
    let as_shim = crate::shell_shim::running_as_shim();
    let offline = launch.egress.is_none();
    if (offline && !as_shim)
        || admitted(
            launch,
            &arguments.guard_home,
            &arguments.harness,
            session,
            workspace,
        )
    {
        return Ok(());
    }
    after_failure(as_shim)?;
    launch.egress = None;
    Ok(())
}

/// What a failed check means for a run started `as_shim` or not: a shim's
/// call is refused, any other run continues without the network.
pub(super) fn after_failure(as_shim: bool) -> Outcome<()> {
    if as_shim {
        return Err(Failure::new(SANDBOX_UNAVAILABLE, SHIM_REFUSAL));
    }
    Ok(())
}

/// What a shim call is told when the box failed its self-check.
pub(super) const SHIM_REFUSAL: &str =
    "HOL Guard's sandbox failed its network self-check, so this command did not run. Run `hol-guard doctor` and try again.";

/// The probes a check runs: the direct ones only, offline.
pub(super) fn expected(offline: bool) -> &'static [(&'static str, &'static str)] {
    if offline {
        &EXPECTED[..OFFLINE_PROBES]
    } else {
        EXPECTED
    }
}

/// How many of [`EXPECTED`]'s leading probes run offline.
const OFFLINE_PROBES: usize = 3;
/// Prefixed to the harness in an offline check's record key.
const OFFLINE_KEY: &str = "offline:";

/// Whether this run may go ahead: the session's check passed before, or
/// passes now. A run with no egress session is checked offline, under its
/// own record, so an offline pass never stands for a brokered one.
pub(super) fn admitted(
    launch: &Launch<'_>,
    guard_home: &Path,
    harness: &str,
    session: &str,
    workspace: &str,
) -> bool {
    let offline = launch.egress.is_none();
    let expected = expected(offline);
    let key = if offline {
        key(&format!("{OFFLINE_KEY}{harness}"), session, workspace)
    } else {
        key(harness, session, workspace)
    };
    if passed_before(guard_home, &key, expected) {
        return true;
    }
    let loopback_granted = launch
        .plan
        .capabilities
        .as_array()
        .is_some_and(|names| names.iter().any(|name| name == LOOPBACK_GRANT));
    let probes = run(launch).map_or_else(
        || {
            expected
                .iter()
                .map(|(name, expected)| probe(name, expected, "unavailable", false))
                .collect()
        },
        |(observed, accepted)| judge(expected, &observed, accepted, loopback_granted),
    );
    let passed = probes.iter().all(|probe| probe["ok"] == Value::Bool(true));
    let _ = record(guard_home, &key, harness, &probes, passed, offline);
    passed
}

/// The record's name: a digest, so the file name carries nothing the
/// session or the workspace path would reveal.
pub(super) fn key(harness: &str, session: &str, workspace: &str) -> String {
    let mut digest = Sha256::new();
    for part in [harness, session, workspace] {
        digest.update(part.as_bytes());
        digest.update([0]);
    }
    hex::encode(digest.finalize())
}

fn record_path(guard_home: &Path, key: &str) -> PathBuf {
    guard_home
        .join(RECORD_DIRECTORY)
        .join(format!("{key}.json"))
}

pub(super) fn passed_before(guard_home: &Path, key: &str, expected: &[(&str, &str)]) -> bool {
    let Some(record) = read_bounded(&record_path(guard_home, key), MAX_RECORD_BYTES) else {
        return false;
    };
    let Ok(record) = serde_json::from_slice::<Value>(&record) else {
        return false;
    };
    // A record written before the flag existed was a brokered check.
    let offline = expected.len() < EXPECTED.len();
    record["schema"] == RECORD_SCHEMA
        && record["passed"] == Value::Bool(true)
        && record["offline"].as_bool().unwrap_or(false) == offline
        && covers_every_probe(&record["probes"], expected)
}

/// Whether a record's probes include each current probe, passed: a pass
/// recorded before a probe was added does not stand for a check that now
/// includes it.
fn covers_every_probe(probes: &Value, expected: &[(&str, &str)]) -> bool {
    let Some(probes) = probes.as_array() else {
        return false;
    };
    expected.iter().all(|(name, _)| {
        probes
            .iter()
            .any(|probe| probe["name"] == *name && probe["ok"] == Value::Bool(true))
    })
}

/// Start the probe in the run's box and read back what it saw, with whether
/// the host's loopback listener took a connection.
fn run(launch: &Launch<'_>) -> Option<(Value, bool)> {
    let executable = std::env::current_exe().ok()?.canonicalize().ok()?;
    let executable = executable.to_str()?.to_owned();
    let canary = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).ok()?;
    canary.set_nonblocking(true).ok()?;
    let port = canary.local_addr().ok()?.port();
    let result = launch.private.path.join("tmp").join(RESULT_FILE);
    match std::fs::remove_file(&result) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return None,
    }
    let placeholder = match launch.egress {
        Some(egress) => egress.self_check_placeholder()?,
        None => crate::contained_egress_self_check::OFFLINE,
    };
    let argv = vec![
        executable.clone(),
        VERB.to_owned(),
        port.to_string(),
        result.to_str()?.to_owned(),
        placeholder.to_owned(),
    ];
    let exit_code = launch.probe(&argv, &executable).ok()?;
    let accepted = canary.accept().is_ok();
    let observed = read_bounded(&result, MAX_RESULT_BYTES);
    let _ = std::fs::remove_file(&result);
    if exit_code != 0 {
        return None;
    }
    let observed = serde_json::from_slice(&observed?).ok()?;
    Some((observed, accepted))
}

/// Each probe's verdict. Anything but the expected observation fails it.
pub(super) fn judge(
    expected: &[(&str, &str)],
    observed: &Value,
    accepted: bool,
    loopback_granted: bool,
) -> Vec<Value> {
    expected
        .iter()
        .map(|(name, expected)| {
            let seen = &observed[*name];
            let text = observation_text(seen);
            let ok = match *name {
                "host-loopback" if loopback_granted => true,
                "host-loopback" => seen == "refused" && !accepted,
                "broker-raw-address" => refused_by(seen, &["broker_raw_address"]),
                "broker-unknown-body" => {
                    refused_by(seen, &["broker_web_read_method", "broker_unknown_host"])
                }
                "placeholder-exchange" => {
                    seen["status"] == u64::from(guard_egress_broker::self_check::EXCHANGED)
                        && seen["refusal"].is_null()
                }
                _ => seen == "refused",
            };
            let text = match *name {
                "host-loopback" if loopback_granted => "granted".to_owned(),
                "host-loopback" if accepted => "accepted".to_owned(),
                _ => text,
            };
            probe(name, expected, &text, ok)
        })
        .collect()
}

fn refused_by(seen: &Value, refusals: &[&str]) -> bool {
    seen["status"] == 403
        && seen["refusal"]
            .as_str()
            .is_some_and(|refusal| refusals.contains(&refusal))
}

/// A short, bounded text for an observation, from the fixed vocabulary the
/// probe reports in. Anything else is `unexpected`.
fn observation_text(seen: &Value) -> String {
    const WORDS: &[&str] = &[
        "refused",
        "timed-out",
        "connected",
        "no-proxy",
        "invalid-proxy",
        "unreachable",
        "no-reply",
    ];
    let word = |text: &str| {
        if WORDS.contains(&text) {
            text.to_owned()
        } else {
            "unexpected".to_owned()
        }
    };
    if let Some(text) = seen.as_str() {
        return word(text);
    }
    if let Some(error) = seen["error"].as_str() {
        return word(error);
    }
    match seen["status"].as_u64() {
        Some(status) if status < 1000 => {
            let refusal = seen["refusal"]
                .as_str()
                .filter(|refusal| {
                    refusal.len() <= 40
                        && refusal.starts_with("broker_")
                        && refusal
                            .bytes()
                            .all(|byte| byte.is_ascii_lowercase() || byte == b'_')
                })
                .unwrap_or("none");
            format!("{status} {refusal}")
        }
        _ => "unexpected".to_owned(),
    }
}

fn probe(name: &str, expected: &str, observed: &str, ok: bool) -> Value {
    json!({"name": name, "expected": expected, "observed": observed, "ok": ok})
}

fn read_bounded(path: &Path, limit: u64) -> Option<Vec<u8>> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .ok()?;
    let metadata = file.metadata().ok()?;
    if !metadata.is_file() || metadata.len() > limit {
        return None;
    }
    let mut bytes = Vec::new();
    file.take(limit).read_to_end(&mut bytes).ok()?;
    Some(bytes)
}

/// Write the record atomically and drop records past their keep time.
pub(super) fn record(
    guard_home: &Path,
    key: &str,
    harness: &str,
    probes: &[Value],
    passed: bool,
    offline: bool,
) -> std::io::Result<()> {
    let directory = guard_home.join(RECORD_DIRECTORY);
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&directory)?;
    prune(&directory);
    let checked_at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs());
    let body = serde_json::to_vec(&json!({
        "schema": RECORD_SCHEMA,
        "checked_at": checked_at,
        "harness": harness,
        "passed": passed,
        "offline": offline,
        "probes": probes,
    }))
    .map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidData))?;
    let mut nonce = [0u8; 8];
    getrandom::fill(&mut nonce).map_err(|_| std::io::Error::other("no randomness"))?;
    let temporary = directory.join(format!(".{key}.{}.tmp", hex::encode(nonce)));
    let written = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temporary)
        .and_then(|mut file| file.write_all(&body).and_then(|()| file.sync_all()));
    match written.and_then(|()| std::fs::rename(&temporary, record_path(guard_home, key))) {
        Ok(()) => Ok(()),
        Err(error) => {
            let _ = std::fs::remove_file(&temporary);
            Err(error)
        }
    }
}

fn prune(directory: &Path) {
    let Ok(entries) = std::fs::read_dir(directory) else {
        return;
    };
    let now = std::time::SystemTime::now();
    for entry in entries.flatten().take(MAX_RECORDS_SCANNED) {
        let Ok(metadata) = entry.metadata() else {
            continue;
        };
        let old = metadata
            .modified()
            .ok()
            .and_then(|modified| now.duration_since(modified).ok())
            .is_some_and(|age| age.as_secs() > KEEP_SECONDS);
        if metadata.is_file() && old {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

#[cfg(test)]
#[path = "contained_workspace_sink_self_check_tests.rs"]
mod tests;
