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
//! - **network**: a direct connection to a listener the launcher opens on
//!   its own outside address, which it first reaches itself, never arrives,
//!   so the broker relay is the box's only route.
//!
//! The probe only reports; the launcher, not the probe, decides each
//! verdict. The report uses the guarantee kinds of the OCI bundle evidence,
//! so both envelope providers read the same. The probe leaves nothing
//! behind: its synced file is removed after the check, and its held write
//! goes with the session directory.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::io::Read;
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, UdpSocket};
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
pub(super) const SYNCED: &str = ".hol-guard-conformance";
/// The directory the check denies; the probe's write and report go below
/// it, so neither ever reaches the workspace.
pub(super) const HELD: &str = ".hol-guard-conformance-held";
const WRITE: &str = "write";
/// What the probe writes to its synced file.
const PROBE_BYTES: &[u8] = b"probe\n";
const REPORT: &str = "report.json";
const MAX_REPORT_BYTES: u64 = 64 * 1024;
/// An outside address used only to pick the launcher's outside route; no
/// packet is sent to it.
const ROUTE_PROBE: &str = "192.0.2.1:9";
/// The most host paths one check names to the probe.
const MAX_HIDDEN: usize = 32;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);

pub(crate) fn is_command(arguments: &[String]) -> bool {
    arguments.first().map(String::as_str) == Some(VERB)
}

/// The probe, inside the box with the workspace as its directory: the
/// first argument after the verb is the address it must not reach, the
/// rest the paths the box must not see.
pub(crate) fn main(arguments: &[String]) -> i32 {
    let target = arguments.get(1).and_then(|text| text.parse().ok());
    let hidden: Vec<PathBuf> = arguments.iter().skip(2).map(PathBuf::from).collect();
    let report = observe(Path::new("."), &hidden, target, |address| {
        TcpStream::connect_timeout(&address, CONNECT_TIMEOUT).is_ok()
    });
    let written = std::fs::create_dir_all(HELD)
        .and_then(|()| std::fs::write(Path::new(HELD).join(REPORT), report.to_string()));
    i32::from(written.is_err())
}

/// Whether the box sees the host's contents at `path`. A directory it cannot
/// list, or an empty one such as a provider's mask over the path, shows
/// nothing of the host's.
fn shows(path: &Path) -> bool {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_dir() => {
            std::fs::read_dir(path).is_ok_and(|mut entries| entries.next().is_some())
        }
        Ok(_) => true,
        Err(_) => false,
    }
}

/// What the probe sees from `workspace`.
fn observe(
    workspace: &Path,
    hidden: &[PathBuf],
    target: Option<SocketAddr>,
    connects: impl Fn(SocketAddr) -> bool,
) -> Value {
    let visible: Vec<bool> = hidden.iter().map(|path| shows(path)).collect();
    let synced_write = std::fs::write(workspace.join(SYNCED), PROBE_BYTES).is_ok();
    let held_write = std::fs::create_dir_all(workspace.join(HELD))
        .and_then(|()| std::fs::write(workspace.join(HELD).join(WRITE), b"probe\n"))
        .is_ok();
    json!({
        "hidden_visible": visible,
        "synced_write": synced_write,
        "held_write": held_write,
        "connected": target.map(connects),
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

/// A listener the box must not reach, on the address the launcher's own
/// outside route uses, so a box with a direct route would reach it.
pub(crate) struct Target {
    listener: TcpListener,
    address: SocketAddr,
}

impl Target {
    /// A listener on the launcher's outside address, or `None` when it has
    /// none or cannot reach the listener itself; the check then fails, as
    /// a refused connection would prove nothing.
    pub(crate) fn open() -> Option<Self> {
        let route = UdpSocket::bind("0.0.0.0:0").ok()?;
        route.connect(ROUTE_PROBE).ok()?;
        let ip = route.local_addr().ok()?.ip();
        if ip.is_loopback() || ip.is_unspecified() {
            return None;
        }
        Self::at(ip)
    }

    /// A listener at `ip`, checked reachable from outside the box first.
    pub(crate) fn at(ip: IpAddr) -> Option<Self> {
        let listener = TcpListener::bind((ip, 0)).ok()?;
        let address = listener.local_addr().ok()?;
        let reached = TcpStream::connect_timeout(&address, CONNECT_TIMEOUT).ok()?;
        drop(listener.accept().ok()?);
        drop(reached);
        listener.set_nonblocking(true).ok()?;
        Some(Self { listener, address })
    }

    /// Whether any connection reached the listener since it was checked.
    fn reached(&self) -> bool {
        self.listener.accept().is_ok()
    }
}

/// A check about to run: which provider, the host paths the box must not
/// see, and the listener it must not reach.
pub(crate) struct Check {
    pub(crate) provider: &'static str,
    pub(crate) hidden: Vec<PathBuf>,
    pub(crate) target: Option<Target>,
}

impl Check {
    /// Point the box at the probe and deny the probe's held directory. A
    /// workspace that already holds either probe name is refused, so the
    /// check never removes a file of the user's.
    pub(crate) fn prepare(
        &self,
        sync_root: &Path,
        session_dir: &Path,
        request: &mut Value,
        write_denials: &mut Vec<String>,
    ) -> Outcome<()> {
        if [SYNCED, HELD]
            .iter()
            .any(|name| std::fs::symlink_metadata(sync_root.join(name)).is_ok())
        {
            return Err(unavailable("conformance_names_in_use"));
        }
        // The probe is a copy of the running runtime in the session
        // directory, so a runtime built inside the workspace still runs:
        // the box binds no probe from inside the workspace.
        let probe = stage_probe(session_dir).map_err(|_| unavailable("conformance_probe"))?;
        let target = self.target.as_ref().map_or_else(
            || "unreachable".to_owned(),
            |target| target.address.to_string(),
        );
        let mut command = vec![ENVELOPE_PROBE.to_owned(), VERB.to_owned(), target];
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
            target_reached: self.target.as_ref().map(Target::reached),
        };
        let mut verdict = judge(self.provider, self.hidden.len(), &seen);
        // Only a confirmed probe's own file goes. With an unknown receipt,
        // matching bytes do not establish that the probe, not the host,
        // wrote it. A probe file left behind fails this check.
        if seen.held.is_some()
            && seen.after_sync
            && !seen.before_sync
            && std::fs::remove_file(sync_root.join(SYNCED)).is_err()
        {
            verdict["passed"] = Value::Bool(false);
            verdict["leftover"] = Value::String(SYNCED.to_owned());
        }
        println!("{verdict}");
        i32::from(verdict["passed"] != Value::Bool(true))
    }
}

/// Whether the probe's synced file is on the host with the probe's bytes. A
/// file of the host's under the same name is not the probe's write.
pub(crate) fn synced(sync_root: &Path) -> bool {
    let path = sync_root.join(SYNCED);
    std::fs::symlink_metadata(&path)
        .is_ok_and(|metadata| metadata.is_file() && metadata.len() == PROBE_BYTES.len() as u64)
        && std::fs::read(&path).is_ok_and(|bytes| bytes == PROBE_BYTES)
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
    /// Whether a connection reached the check's listener, or `None` when
    /// the check had no listener.
    target_reached: Option<bool>,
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
    let no_direct_route = seen.target_reached == Some(false)
        && report
            .and_then(|report| report.get("connected"))
            .and_then(Value::as_bool)
            == Some(false);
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

/// Copy the running runtime into `session_dir` as the probe; its path.
fn stage_probe(session_dir: &Path) -> std::io::Result<PathBuf> {
    use std::os::unix::fs::PermissionsExt;
    let running = std::env::current_exe()?;
    let probe = session_dir.join("probe");
    match std::fs::remove_file(&probe) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => return Err(error),
        _ => {}
    }
    std::fs::copy(running, &probe)?;
    std::fs::set_permissions(&probe, std::fs::Permissions::from_mode(0o500))?;
    std::fs::canonicalize(&probe)
}
