//! BP-T023: an AI tool that still runs the browser server it had before connect.
//!
//! An AI tool reads its MCP servers when a session starts, so after connect a session that was
//! already running keeps the server it started earlier, unpinned or at another version. The
//! settings file then declares the pinned entry while the process that answers browser calls is
//! the old one. This module reads the account's processes and finds, for each connected driver,
//! a package-runner launch of that driver under the AI tool whose version is not the one the
//! connected entry pins. Such a tool needs a restart to finish connecting.
//!
//! Only a launch through a package runner names a version, so a server started as the driver's
//! own installed program is not reported. A version the project's own settings declare is not
//! reported either: a restart would start it again. The scan cannot tell which session of an AI tool a
//! call comes from: while any session of the tool still runs the old server, every session of
//! that tool is told to restart.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

use crate::browser_driver_connect::{self as connect, Driver, Environment, DRIVERS, HARNESSES};
use crate::policy_enforcement::every_server_entry;

/// How long one process scan answers the hook before the next scan.
const SCAN_TTL: Duration = Duration::from_secs(5);

/// How many parents up the scan looks for the AI tool that started a server.
const MAX_DEPTH: usize = 64;

/// One process of this account: its id, its parent's id and its command line.
#[derive(Debug, Clone)]
pub(crate) struct Proc {
    pub(crate) pid: u32,
    pub(crate) parent: Option<u32>,
    pub(crate) argv: Vec<String>,
    /// The folder it runs in, which names the project whose settings also apply.
    pub(crate) cwd: Option<PathBuf>,
}

/// A connected driver an AI tool still runs at the version it had before connect.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Stale {
    pub(crate) driver: &'static str,
    pub(crate) harness: &'static str,
    /// The package spec the running server was started with.
    pub(crate) running: String,
    /// The exact version the connected entry pins.
    pub(crate) pinned: String,
}

impl Stale {
    /// The first line the Browser area and the agent show.
    pub(crate) fn headline(&self) -> String {
        format!("Restart {} to finish connecting.", label(self.harness))
    }

    /// The headline with what is running and what loads after the restart.
    pub(crate) fn text(&self) -> String {
        let driver = connect::driver(self.driver).map_or(self.driver, |driver| driver.label);
        format!(
            "{} It is still running {driver} {} from before the connect. The connected entry pins \
             version {}, which loads when {} starts a new session.",
            self.headline(),
            self.running,
            self.pinned,
            label(self.harness),
        )
    }

    pub(crate) fn to_json(&self) -> Value {
        json!({
            "restart_required": true,
            "running": self.running,
            "pinned": self.pinned,
            "message": self.headline(),
            "detail": self.text(),
        })
    }
}

fn label(harness: &str) -> &str {
    connect::harness_label(harness).unwrap_or(harness)
}

/// The AI tool a process is, by its command line: the `claude`, `codex` or Cursor program, or
/// Node running the Claude Code or Codex package.
pub(crate) fn harness_of(argv: &[String]) -> Option<&'static str> {
    let first = argv.first()?;
    let normalized = first.replace('\\', "/");
    if normalized.contains("/claude/versions/") {
        return Some("claude-code");
    }
    match base_name(first).as_str() {
        "claude" => return Some("claude-code"),
        "codex" => return Some("codex"),
        name if name == "cursor" || name.starts_with("cursor helper") => return Some("cursor"),
        "node" | "bun" => {}
        _ => return None,
    }
    let script = argv.get(1)?.replace('\\', "/");
    if script.contains("/@anthropic-ai/claude-code/") {
        Some("claude-code")
    } else if script.contains("/@openai/codex/") {
        Some("codex")
    } else {
        None
    }
}

/// `/usr/bin/Codex.exe` reads as `codex`.
fn base_name(word: &str) -> String {
    let file = word.rsplit(['/', '\\']).next().unwrap_or(word);
    let lower = file.to_ascii_lowercase();
    lower.strip_suffix(".exe").unwrap_or(&lower).to_owned()
}

/// The spec of `driver` a server under `harness` still runs although no connected entry starts
/// that version; `None` when every such server runs one of the `pinned` versions or a spec that
/// `declares` finds in the settings for the folder the server runs in.
pub(crate) fn stale_spec(
    procs: &[Proc],
    harness: &str,
    driver: &Driver,
    pinned: &[&str],
    declares: &dyn Fn(&Path, &str) -> bool,
) -> Option<String> {
    let parents: HashMap<u32, &Proc> = procs.iter().map(|proc| (proc.pid, proc)).collect();
    procs.iter().find_map(|proc| {
        let spec = driver.started_by(&proc.argv)?;
        if connect::exact_version(&spec).is_some_and(|version| pinned.contains(&version)) {
            return None;
        }
        let stale = under(&parents, proc, harness)
            && !proc.cwd.as_deref().is_some_and(|cwd| declares(cwd, &spec));
        stale.then_some(spec)
    })
}

/// Whether `harness` started `proc`, directly or through other processes.
fn under(parents: &HashMap<u32, &Proc>, proc: &Proc, harness: &str) -> bool {
    let mut next = proc.parent;
    for _ in 0..MAX_DEPTH {
        let Some(parent) = next.and_then(|pid| parents.get(&pid)) else {
            return false;
        };
        if harness_of(&parent.argv) == Some(harness) {
            return true;
        }
        next = parent.parent.filter(|pid| *pid != parent.pid);
    }
    false
}

/// Every connected driver an AI tool still runs at another version, reading what is connected
/// from the AI tools' settings in `environment`.
pub(crate) fn stale(environment: &Environment, procs: &[Proc]) -> Vec<Stale> {
    DRIVERS
        .iter()
        .flat_map(|driver| {
            HARNESSES.iter().filter_map(move |(harness, _)| {
                let plan = connect::plan(driver.id, harness, environment).ok()?;
                if plan.server.action != "already_connected" {
                    return None;
                }
                let pinned = plan.pinned_launch()?.to_owned();
                let declares = |cwd: &Path, spec: &str| {
                    every_server_entry(harness, &environment.home, cwd).is_some_and(|entries| {
                        entries
                            .iter()
                            .any(|entry| driver.spec_of(entry).as_deref() == Some(spec))
                    })
                };
                let running =
                    stale_spec(procs, harness, driver, &plan.pinned_launches(), &declares)?;
                Some(Stale {
                    driver: driver.id,
                    harness,
                    running,
                    pinned,
                })
            })
        })
        .collect()
}

/// This account's processes; empty when the owner cannot be read.
pub(crate) fn processes() -> Vec<Proc> {
    let mut system = System::new();
    system.refresh_processes_specifics(
        ProcessesToUpdate::All,
        true,
        ProcessRefreshKind::nothing()
            .with_cmd(UpdateKind::Always)
            .with_cwd(UpdateKind::Always)
            .with_user(UpdateKind::Always),
    );
    let owner = sysinfo::get_current_pid()
        .ok()
        .and_then(|pid| system.process(pid))
        .and_then(|process| process.user_id())
        .cloned();
    let Some(owner) = owner else {
        return Vec::new();
    };
    system
        .processes()
        .iter()
        .filter(|(_, process)| process.user_id() == Some(&owner))
        .map(|(pid, process)| Proc {
            pid: pid.as_u32(),
            parent: process.parent().map(|parent| parent.as_u32()),
            argv: process
                .cmd()
                .iter()
                .map(|word| word.to_string_lossy().into_owned())
                .collect(),
            cwd: process.cwd().map(Path::to_path_buf),
        })
        .collect()
}

/// The settings the AI tool behind a hook reads: those below the home the hook reports. The
/// resident can run with another home, for example when the Desktop app or a service manager
/// started it, and its settings variables then say nothing about the tool's. A hook that reports
/// no usable home gets this process's own.
pub(crate) fn environment_of(reported: Option<&str>) -> Option<Environment> {
    let own = Environment::current();
    let Some(home) = reported.map(Path::new).filter(|home| home.is_absolute()) else {
        return own;
    };
    own.filter(|own| own.home == home).or_else(|| {
        Some(Environment {
            claude_commands: false,
            home: home.to_path_buf(),
            variables: HashMap::new(),
        })
    })
}

/// The last process scan, with when it was read. Only the processes are kept: the settings are
/// read for every call, so an entry pinned again counts at once.
#[derive(Default)]
pub(crate) struct Scans(Option<(Instant, Vec<Proc>)>);

impl Scans {
    /// The stale servers of `environment`, from a process scan at most [`SCAN_TTL`] old at `now`.
    pub(crate) fn stale(
        &mut self,
        environment: &Environment,
        now: Instant,
        processes: impl FnOnce() -> Vec<Proc>,
    ) -> Vec<Stale> {
        let kept = self
            .0
            .take()
            .filter(|(at, _)| now.saturating_duration_since(*at) < SCAN_TTL);
        let (_, procs) = self.0.insert(kept.unwrap_or_else(|| (now, processes())));
        stale(environment, procs)
    }
}

/// The restart text for a browser call from `harness`, when that tool still runs a server it
/// had before connect. `home` is the user home the hook reports. A burst of browser calls scans
/// the processes once.
pub(crate) fn restart_for(harness: &str, home: Option<&str>) -> Option<String> {
    static SCANS: Mutex<Option<Scans>> = Mutex::new(None);
    let environment = environment_of(home)?;
    let mut scans = SCANS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    scans
        .get_or_insert_with(Scans::default)
        .stale(&environment, Instant::now(), processes)
        .into_iter()
        .find(|stale| stale.harness == harness)
        .map(|stale| stale.text())
}

#[cfg(test)]
#[path = "browser_driver_running_tests.rs"]
mod tests;
