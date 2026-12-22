//! `hol-guard sandbox on`, `off` and `status`: one switch for the silent
//! sandbox per harness (GSR-T001, GSR-T002).
//!
//! The sandbox is three pieces, each with its own gate or store: contained
//! entry (`contained-entry-v1.json`), the egress broker
//! (`egress-broker-v1.json`) and the undo journal. `on` checks every piece
//! first, changes the two gates, reads each back, and on any failed check
//! leaves the harness as if it had never been turned on and names the check:
//! every piece off, or contained entry alone where that is the default. `off` returns
//! the harness to Protected behavior: contained entry off (with the decline
//! `sandbox entry off` records) and the broker off for it. The journal has no
//! switch of its own; it applies to every contained run.
//!
//! `status` changes no setting. It reports the pieces, the rung (ADR 0034) and
//! the one next thing that stops the next rung, and notes a rung that has
//! moved since the rung timeline's last line (the box self-check passing). The box self-check runs inside
//! the sink on a session's first brokered contained run, so `status` cannot
//! run it standalone; when it has not run, the next step says how it runs.

use std::collections::BTreeSet;
use std::io::Write;
use std::path::{Path, PathBuf};

use guard_command::contained_entry::{self, HARNESSES};
use guard_command::enforcement_mode;
use guard_egress_broker::gate as broker;
use serde_json::{json, Value};

use crate::rung_timeline;

const SCHEMA: &str = "guard-sandbox-switch-cli.v1";

pub(crate) const VERBS: [&str; 3] = ["on", "off", "status"];

const USAGE: &str = "usage: hol-guard sandbox {on,off,status} [-h] [--guard-home GUARD_HOME] \
[--harness NAME] [--json]";

const HELP: &str = "\n\nTurn the silent sandbox on or off for a harness, or show where it stands.\n\n\
actions:\n\
  on       turn contained entry and the egress broker on for each --harness, after checking \
each piece. If a check fails that harness goes back to its default and the failed check is named\n\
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
    let home = &options.guard_home;
    match options.action {
        Action::Status => {
            // A rung that changed since the last line, such as the box
            // self-check passing, is noted with the read that saw it.
            let rows: Vec<Value> = harnesses
                .iter()
                .map(|harness| observe(home, host, harness))
                .collect();
            emit(options, out, "ok", &rows);
            0
        }
        Action::Off => {
            let held = gates::hold(home);
            let missing = held
                .as_ref()
                .err()
                .is_some_and(|error| error.kind() == std::io::ErrorKind::NotFound);
            let result = if held.is_ok() || missing {
                gates::turn_off(home, &harnesses)
            } else {
                Err(Piece::Broker)
            };
            match result {
                Ok(()) => {
                    harnesses.iter().for_each(|name| record_rung(home, name, 0));
                    let rows: Vec<Value> = harnesses
                        .iter()
                        .map(|harness| status_row(home, host, harness))
                        .collect();
                    emit(options, out, "ok", &rows);
                    0
                }
                Err(piece) => {
                    let failures = [Failure {
                        piece,
                        harness: None,
                        left: Left::PieceOn,
                    }];
                    report_failures(options, out, err, "error", &[], &failures);
                    1
                }
            }
        }
        Action::On => {
            let (mut rows, mut failures) = (Vec::new(), Vec::new());
            for harness in &harnesses {
                // Held through the rung noted below, so a concurrent change
                // cannot reorder its line ahead of this one.
                let held = gates::hold(home);
                // An unavailable box is refused first, before anything is read.
                let result = if held.is_ok() || !host.box_available {
                    gates::turn_on(home, host, harness)
                } else {
                    Err(Piece::Broker)
                };
                match result {
                    Ok(()) => {
                        let row = status_row(home, host, harness);
                        record_rung(home, harness, row["rung"].as_u64().unwrap_or(0));
                        rows.push(row);
                    }
                    Err(piece) => {
                        // Fail closed: nothing stays on for this harness.
                        if held.is_ok() {
                            let _ = gates::withdraw(home, harness);
                        }
                        // Read it back: a gate that could not be rewritten is
                        // not off, and the rung is only reset once it is.
                        let left = Left::read(home, harness);
                        if left != Left::PieceOn {
                            let row = status_row(home, host, harness);
                            record_rung(home, harness, row["rung"].as_u64().unwrap_or(0));
                        }
                        failures.push(Failure {
                            piece,
                            harness: Some(harness.clone()),
                            left,
                        });
                    }
                }
            }
            if failures.is_empty() {
                emit(options, out, "ok", &rows);
                return 0;
            }
            report_failures(options, out, err, "refused", &rows, &failures);
            1
        }
    }
}

/// Note the rung in the timeline `hol-guard metrics` splits its rates by. The
/// switch has already happened, so a failed note is not an error.
fn record_rung(home: &Path, harness: &str, rung: u64) {
    rung_timeline::append(home, harness, u8::try_from(rung).unwrap_or(0));
}

/// Note the rung only when it differs from the timeline's latest line for the
/// harness, so a rung reached without a switch command is still recorded once.
fn note_rung_change(home: &Path, harness: &str, rung: u64) {
    if u64::from(rung_timeline::latest(home, harness)) != rung {
        record_rung(home, harness, rung);
    }
}

/// Note every harness whose rung has moved since the timeline's last line:
/// the box self-check passing lifts a harness that was switched on, and a
/// failing one drops it. Best effort, run when a metrics report is read.
pub(crate) fn note_rungs(home: &Path) {
    let host = Host {
        box_available: guard_command::pretool::workspace_sandbox_available(),
    };
    note_rungs_for(home, &host);
}

fn note_rungs_for(home: &Path, host: &Host) {
    for harness in HARNESSES {
        // The read and its note happen under the switch lock, or not at all.
        let Ok(_held) = gates::hold(home) else {
            return;
        };
        // Nothing is on and nothing was recorded: the rung is 0 and stays 0.
        if !contained_entry::enabled(Some(home), harness)
            && rung_timeline::latest(home, harness) == 0
        {
            continue;
        }
        let row = status_row(home, host, harness);
        note_rung_change(home, harness, row["rung"].as_u64().unwrap_or(0));
    }
}

/// A status row whose rung is noted under the switch lock: a status read that
/// paused while a switch changed the gates would otherwise append a stale rung
/// after the switch's own. Without the lock the row is shown and not noted.
fn observe(home: &Path, host: &Host, harness: &str) -> Value {
    let held = gates::hold(home).ok();
    let row = status_row(home, host, harness);
    if held.is_some() {
        note_rung_change(home, harness, row["rung"].as_u64().unwrap_or(0));
    }
    row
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

/// One refused check: the piece, the harness it was for, and what is read
/// back for it afterwards.
struct Failure {
    piece: Piece,
    harness: Option<String>,
    left: Left,
}

fn failure_json(failure: &Failure) -> Value {
    json!({
        "failed_check": failure.piece.code(),
        "harness": failure.harness,
        "every_piece_off": failure.left == Left::Off,
        "back_to_default": failure.left == Left::Default,
    })
}

/// One result for the whole invocation: with `--json` a single document that
/// holds the harnesses that did switch and every failure, the first failure's
/// fields at the top level.
fn report_failures(
    options: &Options,
    out: &mut dyn Write,
    err: &mut dyn Write,
    status: &str,
    rows: &[Value],
    failures: &[Failure],
) {
    if options.json {
        let mut body = failure_json(&failures[0]);
        body["schema"] = json!(SCHEMA);
        body["status"] = json!(status);
        body["harnesses"] = json!(rows);
        body["failures"] = failures.iter().map(failure_json).collect();
        let _ = writeln!(out, "{body}");
        return;
    }
    if !rows.is_empty() {
        let _ = write_text(out, rows);
    }
    for failure in failures {
        let left = match (status == "refused", failure.left) {
            (true, Left::Off) => " Nothing is on for that harness.",
            (true, Left::Default) => " That harness keeps its default: contained entry on.",
            (true, Left::PieceOn) => {
                " A piece could not be switched off; run `hol-guard sandbox off`."
            }
            _ => "",
        };
        let _ = writeln!(
            err,
            "hol-guard sandbox: check failed ({}): {}.{left}",
            failure.piece.code(),
            failure.piece.sentence()
        );
    }
}

#[path = "sandbox_switch_gates.rs"]
mod gates;
use gates::Left;

#[path = "sandbox_switch_next.rs"]
mod next;

#[cfg(test)]
#[path = "sandbox_switch_cli_tests.rs"]
mod tests;
