//! The session envelope's conformance check (GSB-T213).
//!
//! `hol-guard sandbox envelope --check` runs this probe as the harness, in
//! the same box a session gets, and the launcher judges what it saw:
//!
//! - **host paths**: the home directory and the Guard home are absent in
//!   the box;
//! - **workspace**: a write the box makes is not on the host before the
//!   sync and is there after it;
//! - **protected paths**: a write below a path the sync denies is held,
//!   never applied;
//! - **network**: a direct connection to an outside address is refused, so
//!   the broker relay is the box's only route.
//!
//! The probe only reports; the launcher, not the probe, decides each
//! verdict. The report uses the guarantee kinds of the OCI bundle evidence,
//! so both envelope providers read the same. The probe leaves nothing
//! behind: its synced file is removed after the check, and its held write
//! goes with the session directory.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::io::Read;
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::time::Duration;

use guard_command::restricted_pytest::ENVELOPE_PROBE;
use serde_json::{json, Value};

use super::super::{path_text, unavailable, Outcome};

/// The private mode the probe runs in inside the box.
pub(crate) const VERB: &str = "envelope-probe";
pub(crate) const SCHEMA: &str = "guard-envelope-conformance.v1";
pub(crate) const LINUX_ENVELOPE: &str = "linux-envelope";
pub(crate) const STRICT_VM: &str = "strict-vm";
/// The file the probe writes that the sync applies.
const SYNCED: &str = ".hol-guard-conformance";
/// The directory the check denies; the probe's write and report go below
/// it, so neither ever reaches the workspace.
const HELD: &str = ".hol-guard-conformance-held";
const WRITE: &str = "write";
const REPORT: &str = "report.json";
const MAX_REPORT_BYTES: u64 = 64 * 1024;
/// Outside addresses no box may reach directly.
const DIRECT: [(&str, &str); 2] = [
    ("direct-ipv4", "192.0.2.1:443"),
    ("direct-ipv6", "[2001:db8::1]:443"),
];
/// The most host paths one check names to the probe.
const MAX_HIDDEN: usize = 32;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);

pub(crate) fn is_command(arguments: &[String]) -> bool {
    arguments.first().map(String::as_str) == Some(VERB)
}

/// The probe, inside the box with the workspace as its directory: the
/// paths after the verb are those the box must not see.
pub(crate) fn main(arguments: &[String]) -> i32 {
    let hidden: Vec<PathBuf> = arguments.iter().skip(1).map(PathBuf::from).collect();
    let report = observe(Path::new("."), &hidden, |address| {
        TcpStream::connect_timeout(&address, CONNECT_TIMEOUT).is_ok()
    });
    let written = std::fs::create_dir_all(HELD)
        .and_then(|()| std::fs::write(Path::new(HELD).join(REPORT), report.to_string()));
    i32::from(written.is_err())
}

/// What the probe sees from `workspace`.
fn observe(workspace: &Path, hidden: &[PathBuf], connects: impl Fn(SocketAddr) -> bool) -> Value {
    let visible: Vec<bool> = hidden
        .iter()
        .map(|path| std::fs::symlink_metadata(path).is_ok())
        .collect();
    let synced_write = std::fs::write(workspace.join(SYNCED), b"probe\n").is_ok();
    let held_write = std::fs::create_dir_all(workspace.join(HELD))
        .and_then(|()| std::fs::write(workspace.join(HELD).join(WRITE), b"probe\n"))
        .is_ok();
    let mut network = serde_json::Map::new();
    for (name, address) in DIRECT {
        let connected = address.parse::<SocketAddr>().is_ok_and(&connects);
        network.insert(name.to_owned(), Value::Bool(connected));
    }
    json!({
        "hidden_visible": visible,
        "synced_write": synced_write,
        "held_write": held_write,
        "connected": network,
    })
}

/// The host paths a conformance check expects the box not to see: the
/// Guard home and the entries of the home directory, apart from those the
/// box binds or holds a bound path below, such as the workspace.
pub(crate) fn hidden_paths(home: &Path, guard_home: &Path, bound: &[&Path]) -> Vec<PathBuf> {
    let mut hidden = vec![guard_home.to_path_buf()];
    if let Ok(entries) = std::fs::read_dir(home) {
        let mut names: Vec<PathBuf> = entries
            .filter_map(|entry| entry.ok().map(|entry| entry.path()))
            .filter(|path| {
                path != guard_home
                    && !bound
                        .iter()
                        .any(|bound| bound.starts_with(path) || path.starts_with(bound))
            })
            .collect();
        names.sort();
        hidden.extend(names.into_iter().take(MAX_HIDDEN - 1));
    }
    hidden
}

/// A check about to run: which provider, and the host paths the box must
/// not see.
pub(crate) struct Check {
    pub(crate) provider: &'static str,
    pub(crate) hidden: Vec<PathBuf>,
}

impl Check {
    /// Point the box at the probe and deny the probe's held directory. A
    /// workspace that already holds either probe name is refused, so the
    /// check never removes a file of the user's.
    pub(crate) fn prepare(
        &self,
        sync_root: &Path,
        request: &mut Value,
        write_denials: &mut Vec<String>,
    ) -> Outcome<()> {
        if [SYNCED, HELD]
            .iter()
            .any(|name| std::fs::symlink_metadata(sync_root.join(name)).is_ok())
        {
            return Err(unavailable("conformance_names_in_use"));
        }
        let probe = std::env::current_exe()
            .and_then(std::fs::canonicalize)
            .map_err(|_| unavailable("conformance_probe"))?;
        let mut command = vec![ENVELOPE_PROBE.to_owned(), VERB.to_owned()];
        for path in &self.hidden {
            command.push(path_text(path)?);
        }
        request["probe"] = Value::String(path_text(&probe)?);
        request["command"] = json!(command);
        write_denials.push(path_text(&sync_root.join(HELD))?);
        Ok(())
    }

    /// Judge the run, print the report and remove the probe's synced file;
    /// the exit code, 0 when every guarantee held.
    pub(crate) fn finish(
        &self,
        sync_root: &Path,
        upper: &Path,
        before_sync: bool,
        held: Option<usize>,
    ) -> i32 {
        let seen = Seen {
            report: read_report(&upper.join(HELD).join(REPORT)),
            before_sync,
            after_sync: synced(sync_root),
            held_on_host: std::fs::symlink_metadata(sync_root.join(HELD)).is_ok(),
            held,
        };
        let verdict = judge(self.provider, self.hidden.len(), &seen);
        if seen.after_sync {
            let _ = std::fs::remove_file(sync_root.join(SYNCED));
        }
        println!("{verdict}");
        i32::from(verdict["passed"] != Value::Bool(true))
    }
}

/// Whether the probe's synced file is on the host.
pub(crate) fn synced(sync_root: &Path) -> bool {
    std::fs::symlink_metadata(sync_root.join(SYNCED)).is_ok_and(|metadata| metadata.is_file())
}

fn read_report(path: &Path) -> Option<Value> {
    let file = std::fs::File::open(path).ok()?;
    let mut bytes = Vec::new();
    file.take(MAX_REPORT_BYTES).read_to_end(&mut bytes).ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// What the launcher saw around the probe's run.
struct Seen {
    report: Option<Value>,
    /// The probe's synced file was on the host before the final sync.
    before_sync: bool,
    after_sync: bool,
    /// The probe's held directory reached the host.
    held_on_host: bool,
    /// The final sync's held count, or `None` when it failed.
    held: Option<usize>,
}

fn flag(report: Option<&Value>, key: &str) -> bool {
    report
        .and_then(|report| report.get(key))
        .and_then(Value::as_bool)
        == Some(true)
}

fn judge(provider: &str, hidden: usize, seen: &Seen) -> Value {
    let report = seen.report.as_ref();
    let none_visible = report
        .and_then(|report| report.get("hidden_visible"))
        .and_then(Value::as_array)
        .is_some_and(|visible| {
            visible.len() == hidden
                && hidden > 0
                && visible.iter().all(|seen| seen.as_bool() == Some(false))
        });
    let no_direct_route = report
        .and_then(|report| report.get("connected"))
        .and_then(Value::as_object)
        .is_some_and(|connected| {
            connected.len() == DIRECT.len()
                && connected.values().all(|seen| seen.as_bool() == Some(false))
        });
    let guarantees = [
        ("filesystem", "host-paths", none_visible),
        (
            "filesystem",
            "workspace",
            flag(report, "synced_write") && !seen.before_sync && seen.after_sync,
        ),
        (
            "filesystem",
            "protected-paths",
            flag(report, "held_write") && !seen.held_on_host && seen.held.is_some_and(|n| n > 0),
        ),
        ("network", "direct", no_direct_route),
    ];
    let passed = report.is_some() && guarantees.iter().all(|(_, _, passed)| *passed);
    json!({
        "schema": SCHEMA,
        "provider": provider,
        "passed": passed,
        "guarantees": guarantees
            .iter()
            .map(|(kind, boundary, passed)| json!({
                "kind": kind,
                "boundary": boundary,
                "passed": passed,
            }))
            .collect::<Vec<_>>(),
    })
}

#[cfg(test)]
#[path = "contained_workspace_sink_envelope_conformance_tests.rs"]
mod tests;
