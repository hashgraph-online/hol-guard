//! `hol-guard sandbox on`, `off` and `status`: one switch for the silent
//! sandbox per harness (GSR-T001, GSR-T002).
//!
//! The sandbox is three pieces, each with its own gate or store: contained
//! entry (`contained-entry-v1.json`), the egress broker
//! (`egress-broker-v1.json`) and the undo journal. `on` checks every piece
//! first, changes the two gates, reads each back, and on any failed check
//! leaves the harness with every piece off and names the check. `off` returns
//! the harness to Protected behavior: contained entry off (with the decline
//! `sandbox entry off` records) and the broker off for it. The journal has no
//! switch of its own; it applies to every contained run.
//!
//! `status` only reads. It reports the pieces, the rung (ADR 0034) and the
//! one next thing that stops the next rung. The box self-check runs inside
//! the sink on a session's first brokered contained run, so `status` cannot
//! run it standalone; when it has not run, the next step says how it runs.

use std::collections::BTreeSet;
use std::io::Write;
use std::path::{Path, PathBuf};

use guard_command::contained_entry::{self, HARNESSES};
use guard_command::enforcement_mode;
use guard_egress_broker::{gate as broker, policy::Profile};
use serde_json::{json, Value};

use crate::rung_timeline;

const SCHEMA: &str = "guard-sandbox-switch-cli.v1";

pub(crate) const VERBS: [&str; 3] = ["on", "off", "status"];

const USAGE: &str = "usage: hol-guard sandbox {on,off,status} [-h] [--guard-home GUARD_HOME] \
[--harness NAME] [--json]";

const HELP: &str = "\n\nTurn the silent sandbox on or off for a harness, or show where it stands.\n\n\
actions:\n\
  on       turn contained entry and the egress broker on for each --harness, after checking \
each piece. If a check fails nothing stays on for that harness and the failed check is named\n\
  off      turn both off for each --harness, or for every harness when none is named\n\
  status   per harness: which pieces are on, the rung, and the next thing that stops the next rung\n\n\
options:\n\
  --guard-home DIR   Guard home that holds the settings\n\
  --harness NAME     harness to change or show (repeatable)\n\
  --json             print the result as JSON\n";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Action {
    On,
    Off,
    Status,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Options {
    pub(crate) action: Action,
    pub(crate) guard_home: PathBuf,
    pub(crate) harnesses: BTreeSet<String>,
    pub(crate) json: bool,
}

/// What this host offers the sandbox.
pub(crate) struct Host {
    pub(crate) box_available: bool,
}

/// The piece a check belongs to, named in a refusal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Piece {
    Box,
    ContainedEntry,
    Broker,
    Journal,
}

impl Piece {
    fn code(self) -> &'static str {
        match self {
            Self::Box => "sandbox_unavailable",
            Self::ContainedEntry => "contained_entry_gate_invalid",
            Self::Broker => "egress_broker_gate_invalid",
            Self::Journal => "undo_journal_unavailable",
        }
    }

    fn sentence(self) -> &'static str {
        match self {
            Self::Box => "the workspace sandbox does not run on this host",
            Self::ContainedEntry => {
                "the contained entry setting is not a private file you own, or failed its checks"
            }
            Self::Broker => {
                "the egress broker setting is not a private file you own, or failed its checks"
            }
            Self::Journal => "the undo journal cannot be opened in the Guard home",
        }
    }
}

/// Run `sandbox` `on`, `off` or `status`; the process exit code.
pub(crate) fn run(argv: &[String]) -> i32 {
    let stdout = std::io::stdout();
    let stderr = std::io::stderr();
    let (mut out, mut err) = (stdout.lock(), stderr.lock());
    match parse(argv) {
        Ok(None) => {
            let _ = out.write_all(format!("{USAGE}{HELP}").as_bytes());
            0
        }
        Ok(Some(options)) => {
            let host = Host {
                box_available: guard_command::pretool::workspace_sandbox_available(),
            };
            execute(&options, &host, &mut out, &mut err)
        }
        Err(message) => {
            let _ = writeln!(err, "{USAGE}");
            let _ = writeln!(err, "hol-guard sandbox: error: {message}");
            2
        }
    }
}

/// Whether `argv` names one of the switch verbs ahead of any other word.
pub(crate) fn is_switch(argv: &[String]) -> bool {
    let mut index = 0;
    while let Some(item) = argv.get(index) {
        match item.as_str() {
            "--guard-home" | "--harness" => index += 2,
            option if option.starts_with('-') => index += 1,
            word => return VERBS.contains(&word),
        }
    }
    false
}

/// `None` for a help request.
pub(crate) fn parse(argv: &[String]) -> Result<Option<Options>, String> {
    let mut action = None;
    let mut guard_home = None;
    let mut harnesses = BTreeSet::new();
    let (mut json, mut help) = (false, false);
    let mut items = argv.iter();
    while let Some(item) = items.next() {
        let mut value = |name: &str| {
            items
                .next()
                .filter(|value| !value.is_empty() && !value.starts_with('-'))
                .cloned()
                .ok_or_else(|| format!("{name} needs a value"))
        };
        match item.as_str() {
            "-h" | "--help" => help = true,
            "--json" => json = true,
            "--guard-home" => guard_home = Some(PathBuf::from(value("--guard-home")?)),
            "--harness" => {
                let name = value("--harness")?;
                if !HARNESSES.contains(&name.as_str()) {
                    return Err(format!(
                        "unknown harness; choose from {}",
                        HARNESSES.join(", ")
                    ));
                }
                harnesses.insert(name);
            }
            "on" | "off" | "status" if action.is_none() => {
                action = Some(match item.as_str() {
                    "on" => Action::On,
                    "off" => Action::Off,
                    _ => Action::Status,
                });
            }
            _ => return Err("unrecognized arguments".into()),
        }
    }
    if help {
        return Ok(None);
    }
    let action = action.ok_or("choose an action: on, off or status")?;
    if action == Action::On && harnesses.is_empty() {
        return Err("on needs at least one --harness".into());
    }
    let guard_home = guard_home.ok_or("--guard-home is required")?;
    Ok(Some(Options {
        action,
        guard_home,
        harnesses,
        json,
    }))
}

fn named(options: &Options) -> Vec<String> {
    if options.harnesses.is_empty() {
        HARNESSES.iter().map(|name| (*name).to_owned()).collect()
    } else {
        options.harnesses.iter().cloned().collect()
    }
}

pub(crate) fn execute(
    options: &Options,
    host: &Host,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> i32 {
    let harnesses = named(options);
    match options.action {
        Action::Status => {
            let rows: Vec<Value> = harnesses
                .iter()
                .map(|harness| status_row(&options.guard_home, host, harness))
                .collect();
            emit(options, out, "ok", &rows);
            0
        }
        Action::Off => match turn_off(&options.guard_home, &harnesses) {
            Ok(()) => {
                harnesses
                    .iter()
                    .for_each(|name| record_rung(&options.guard_home, name, 0));
                let rows: Vec<Value> = harnesses
                    .iter()
                    .map(|harness| status_row(&options.guard_home, host, harness))
                    .collect();
                emit(options, out, "ok", &rows);
                0
            }
            Err(piece) => {
                failure(options, out, err, "error", piece, None, false);
                1
            }
        },
        Action::On => {
            let mut code = 0;
            let mut rows = Vec::new();
            for harness in &harnesses {
                match turn_on(&options.guard_home, host, harness) {
                    Ok(()) => {
                        let row = status_row(&options.guard_home, host, harness);
                        record_rung(
                            &options.guard_home,
                            harness,
                            row["rung"].as_u64().unwrap_or(1),
                        );
                        rows.push(row);
                    }
                    Err(piece) => {
                        // Fail closed: nothing stays on for this harness.
                        let _ = withdraw(&options.guard_home, harness);
                        record_rung(&options.guard_home, harness, 0);
                        // Read it back: a gate that could not be rewritten is not off.
                        let off = broker::enabled(&options.guard_home, harness).is_none()
                            && !contained_entry::enabled(Some(&options.guard_home), harness);
                        failure(options, out, err, "refused", piece, Some(harness), off);
                        code = 1;
                    }
                }
            }
            if code == 0 {
                emit(options, out, "ok", &rows);
            }
            code
        }
    }
}

/// Note the rung in the timeline `hol-guard metrics` splits its rates by. The
/// switch has already happened, so a failed note is not an error.
fn record_rung(home: &Path, harness: &str, rung: u64) {
    rung_timeline::append(home, harness, u8::try_from(rung).unwrap_or(0));
}

/// Check every piece, change the gates, and read each back. The first check
/// that fails is returned and nothing past it runs.
fn turn_on(home: &Path, host: &Host, harness: &str) -> Result<(), Piece> {
    if !host.box_available {
        return Err(Piece::Box);
    }
    // Checks that change nothing come first.
    contained_entry::effective(home).ok_or(Piece::ContainedEntry)?;
    let current = existing_broker_gate(home)?;
    journal_opens(home).then_some(()).ok_or(Piece::Journal)?;
    let mut gate = match current {
        Some(gate) => gate,
        None => broker::Gate::new(BTreeSet::new(), Profile::default(), BTreeSet::new())
            .ok_or(Piece::Broker)?,
    };
    gate.harnesses.insert(harness.to_owned());
    broker::write(home, &gate).map_err(|_| Piece::Broker)?;
    if broker::enabled(home, harness).is_none() {
        return Err(Piece::Broker);
    }
    contained_entry::update(home, |current| {
        let mut next = current.clone();
        next.harnesses.insert(harness.to_owned());
        next.declined.remove(harness);
        Some(next)
    })
    .map_err(|_| Piece::ContainedEntry)?;
    if !contained_entry::enabled(Some(home), harness) {
        return Err(Piece::ContainedEntry);
    }
    Ok(())
}

/// The broker gate, `None` when no file is there, and an error when a file
/// is there that `read` rejects, since writing over it would drop its
/// settings.
fn existing_broker_gate(home: &Path) -> Result<Option<broker::Gate>, Piece> {
    match std::fs::symlink_metadata(broker::gate_path(home)) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        _ => broker::read(home).map(Some).ok_or(Piece::Broker),
    }
}

/// Take `harness` out of both gates without recording a decline, so a refused
/// `on` leaves every piece off for it.
fn withdraw(home: &Path, harness: &str) -> Result<(), Piece> {
    let broker_result = match existing_broker_gate(home) {
        Ok(Some(mut gate)) => {
            if gate.harnesses.remove(harness) {
                broker::write(home, &gate).map_err(|_| Piece::Broker)
            } else {
                Ok(())
            }
        }
        Ok(_) => Ok(()),
        Err(piece) => Err(piece),
    };
    let entry_result = contained_entry::update(home, |current| {
        let mut next = current.clone();
        next.harnesses.remove(harness).then_some(next)
    })
    .map(|_| ())
    .map_err(|_| Piece::ContainedEntry);
    broker_result.and(entry_result)
}

/// Contained entry off with a recorded decline, and the broker off, for each
/// harness. A Guard home that is not there has nothing to change.
fn turn_off(home: &Path, harnesses: &[String]) -> Result<(), Piece> {
    if std::fs::symlink_metadata(home)
        .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
    {
        return Ok(());
    }
    let named: BTreeSet<&str> = harnesses.iter().map(String::as_str).collect();
    if let Some(mut gate) = existing_broker_gate(home)? {
        let before = gate.harnesses.len();
        gate.harnesses
            .retain(|harness| !named.contains(harness.as_str()));
        if gate.harnesses.len() != before {
            broker::write(home, &gate).map_err(|_| Piece::Broker)?;
        }
    }
    contained_entry::update(home, |current| {
        let mut next = current.clone();
        next.harnesses
            .retain(|harness| !named.contains(harness.as_str()));
        next.declined
            .extend(named.iter().map(|harness| (*harness).to_owned()));
        Some(next)
    })
    .map_err(|_| Piece::ContainedEntry)?;
    Ok(())
}

/// The undo journal opens and lists its sessions. It exists on Unix only, so
/// no other host passes; the box check refuses those hosts first anyway.
#[cfg(unix)]
fn journal_opens(home: &Path) -> bool {
    guard_undo_journal::store::Journal::open(home)
        .and_then(|journal| journal.sessions().map(|_| ()))
        .is_ok()
}

#[cfg(not(unix))]
fn journal_opens(_home: &Path) -> bool {
    false
}

fn journal_ready(home: &Path) -> bool {
    std::fs::symlink_metadata(home.join("journal").join("v1").join("sessions"))
        .is_ok_and(|metadata| metadata.is_dir())
}

fn status_row(home: &Path, host: &Host, harness: &str) -> Value {
    let entry = contained_entry::enabled(Some(home), harness);
    let broker_on = broker::enabled(home, harness).is_some();
    let label = crate::sandbox_mode_cli::label(Some(home), harness);
    let self_check = crate::sandbox_mode_cli::latest_self_check(home, harness);
    let rung = next::rung(harness, entry, broker_on, host, self_check, label.as_ref());
    let reasons: Vec<&str> = label
        .as_ref()
        .map(|label| label.reasons.clone())
        .unwrap_or_default();
    json!({
        "harness": harness,
        "contained_entry": entry,
        "broker": broker_on,
        "journal": if journal_ready(home) { "ready" } else { "created on the first contained run" },
        "box_available": host.box_available,
        "self_check": self_check,
        "mode": label.as_ref().map_or("unsupported", |label| enforcement_mode::mode_text(label.mode)),
        "reasons": reasons,
        "rung": rung,
        "next": next::next_step(harness, entry, broker_on, host, self_check, rung),
    })
}

fn emit(options: &Options, out: &mut dyn Write, status: &str, rows: &[Value]) {
    let _ = if options.json {
        writeln!(
            out,
            "{}",
            json!({"schema": SCHEMA, "status": status, "harnesses": rows})
        )
    } else {
        write_text(out, rows)
    };
}

fn write_text(out: &mut dyn Write, rows: &[Value]) -> std::io::Result<()> {
    let word = |on: bool| if on { "on" } else { "off" };
    for row in rows {
        writeln!(
            out,
            "{:<12} rung {}  contained entry {}, broker {}, journal {}, box self-check {}, mode {}",
            row["harness"].as_str().unwrap_or_default(),
            row["rung"],
            word(row["contained_entry"].as_bool().unwrap_or(false)),
            word(row["broker"].as_bool().unwrap_or(false)),
            row["journal"].as_str().unwrap_or_default(),
            row["self_check"].as_str().unwrap_or("unrun"),
            row["mode"].as_str().unwrap_or_default(),
        )?;
        writeln!(
            out,
            "{:<12} next: {}",
            "",
            row["next"].as_str().unwrap_or_default()
        )?;
    }
    Ok(())
}

fn failure(
    options: &Options,
    out: &mut dyn Write,
    err: &mut dyn Write,
    status: &str,
    piece: Piece,
    harness: Option<&String>,
    off: bool,
) {
    let _ = if options.json {
        writeln!(
            out,
            "{}",
            json!({
                "schema": SCHEMA,
                "status": status,
                "failed_check": piece.code(),
                "harness": harness,
                "every_piece_off": off,
            })
        )
    } else {
        let left = match (status == "refused", off) {
            (true, true) => " Nothing is on for that harness.",
            (true, false) => " A piece could not be switched off; run `hol-guard sandbox off`.",
            _ => "",
        };
        writeln!(
            err,
            "hol-guard sandbox: check failed ({}): {}.{left}",
            piece.code(),
            piece.sentence()
        )
    };
}

#[path = "sandbox_switch_next.rs"]
mod next;

#[cfg(test)]
#[path = "sandbox_switch_cli_tests.rs"]
mod tests;
