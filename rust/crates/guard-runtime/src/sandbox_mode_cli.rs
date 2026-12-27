//! `hol-guard sandbox mode`: the mode each harness runs in on this host
//! (GSB-T172).
//!
//! The mode comes from `guard_command::enforcement_mode`, the one resolver
//! every surface uses, so this command never disagrees with the health
//! report. The command only reads: the box's availability on this host and
//! the last self-check record the contained sink wrote for each harness.

use std::io::Write;
use std::path::{Path, PathBuf};

use guard_command::enforcement_mode::{self, ModeEvidence, ModeLabel, SelfCheck};
use guard_command::{contained_entry::HARNESSES, harness_profile_set};
use serde_json::{json, Value};

const SCHEMA: &str = "guard-sandbox-mode-cli.v1";
const RECORD_DIRECTORY: &str = "egress-broker/self-check";
const RECORD_SCHEMA: &str = "guard-egress-self-check.v1";
const MAX_RECORD_BYTES: u64 = 16 * 1024;
const MAX_RECORDS_SCANNED: usize = 1024;

pub(crate) const USAGE: &str =
    "usage: hol-guard sandbox mode [-h] [--guard-home GUARD_HOME] [--harness NAME] [--json]";

const HELP: &str = "\n\nShow whether Guard enforces each harness in its box on this host, \
or only reviews it.\n\n\
modes:\n\
  enforced            the box holds; Guard does not ask about command text\n\
  harness-contained   Guard's box cannot run; the harness's own sandbox is verified\n\
  advisory            Guard reviews tool calls as before\n\n\
options:\n\
  --guard-home DIR   Guard home that holds the self-check records\n\
  --harness NAME     harness to show (repeatable)\n\
  --json             print the result as JSON\n";

#[derive(Debug, Default, PartialEq, Eq)]
struct Options {
    guard_home: Option<PathBuf>,
    harnesses: Vec<String>,
    json: bool,
    help: bool,
}

/// Run `sandbox mode` with the arguments after `mode`.
pub(crate) fn run(argv: &[String]) -> i32 {
    let stdout = std::io::stdout();
    let stderr = std::io::stderr();
    let (mut out, mut err) = (stdout.lock(), stderr.lock());
    match parse(argv) {
        Ok(options) if options.help => {
            let _ = out.write_all(format!("{USAGE}{HELP}").as_bytes());
            0
        }
        Ok(options) => {
            let box_available = guard_command::pretool::workspace_sandbox_available();
            execute(&options, box_available, &mut out, &mut err)
        }
        Err(message) => {
            let _ = writeln!(err, "{USAGE}");
            let _ = writeln!(err, "hol-guard sandbox mode: error: {message}");
            2
        }
    }
}

fn known(name: &str) -> bool {
    HARNESSES.contains(&name) || harness_profile_set::harnesses().contains(&name)
}

fn parse(argv: &[String]) -> Result<Options, String> {
    let mut options = Options::default();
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
            "-h" | "--help" => options.help = true,
            "--json" => options.json = true,
            "--guard-home" => options.guard_home = Some(PathBuf::from(value("--guard-home")?)),
            "--harness" => {
                let name = value("--harness")?;
                if !known(&name) {
                    return Err("unknown harness".into());
                }
                if !options.harnesses.contains(&name) {
                    options.harnesses.push(name);
                }
            }
            _ => return Err("unrecognized arguments".into()),
        }
    }
    if !options.help && options.guard_home.is_none() {
        return Err("--guard-home is required".into());
    }
    Ok(options)
}

fn execute(
    options: &Options,
    box_available: bool,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> i32 {
    let (Some(home), Some(platform)) = (
        options.guard_home.as_deref(),
        enforcement_mode::current_platform(),
    ) else {
        let _ = writeln!(
            err,
            "hol-guard sandbox mode: this platform is not supported"
        );
        return 1;
    };
    let harnesses: Vec<String> = if options.harnesses.is_empty() {
        HARNESSES.iter().map(|name| (*name).to_owned()).collect()
    } else {
        options.harnesses.clone()
    };
    let rows: Vec<Value> = harnesses
        .iter()
        .map(|harness| {
            let self_check = latest_self_check(home, harness);
            let label = enforcement_mode::resolve(
                harness,
                ModeEvidence {
                    platform,
                    box_available,
                    self_check,
                    harness_sandbox_verified: false,
                    envelope_in_force: false,
                },
            );
            json!({
                "harness": label.harness,
                "mode": enforcement_mode::mode_text(label.mode),
                "reasons": label.reasons,
                "rung_cap": enforcement_mode::rung_cap_line(&label),
                "self_check": self_check,
            })
        })
        .collect();
    let _ = if options.json {
        writeln!(
            out,
            "{}",
            json!({
                "schema": SCHEMA,
                "status": "ok",
                "platform": platform,
                "sandbox_available": box_available,
                "harnesses": rows,
            })
        )
    } else {
        write_text(out, &rows)
    };
    0
}

fn write_text(out: &mut dyn Write, rows: &[Value]) -> std::io::Result<()> {
    for row in rows {
        let reasons: Vec<&str> = row["reasons"]
            .as_array()
            .map(|reasons| reasons.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        let harness = row["harness"].as_str().unwrap_or_default();
        let mode = row["mode"].as_str().unwrap_or_default();
        if reasons.is_empty() {
            writeln!(out, "{harness:<12} {mode}")?;
        } else {
            writeln!(out, "{harness:<12} {mode:<18} {}", reasons.join(", "))?;
        }
        if let Some(cap) = row["rung_cap"].as_str() {
            writeln!(out, "  {cap}")?;
        }
    }
    Ok(())
}

/// `harness`'s mode on this host, reading its self-check from `guard_home`
/// when there is one. `None` on a platform Guard does not support.
pub(crate) fn label(guard_home: Option<&Path>, harness: &str) -> Option<ModeLabel> {
    let platform = enforcement_mode::current_platform()?;
    let self_check = guard_home.map_or(SelfCheck::Unrun, |home| latest_self_check(home, harness));
    Some(enforcement_mode::resolve(
        harness,
        ModeEvidence {
            platform,
            box_available: guard_command::pretool::workspace_sandbox_available(),
            self_check,
            harness_sandbox_verified: false,
            envelope_in_force: false,
        },
    ))
}

/// What the newest self-check record for `harness` says. A record that is
/// missing, oversized, a link or malformed counts as no check at all. A
/// directory holding more records than one scan reads, or one whose listing
/// fails, counts as no check too: entries come in no order, so the newest
/// could be past the cut or behind the failure.
pub(crate) fn latest_self_check(guard_home: &Path, harness: &str) -> SelfCheck {
    let Ok(entries) = std::fs::read_dir(guard_home.join(RECORD_DIRECTORY)) else {
        return SelfCheck::Unrun;
    };
    let mut newest: Option<(u64, bool)> = None;
    for (index, entry) in entries.enumerate() {
        // A listing that fails part way could hide a newer, failed record.
        let Ok(entry) = entry else {
            return SelfCheck::Unrun;
        };
        if index >= MAX_RECORDS_SCANNED {
            return SelfCheck::Unrun;
        }
        let path = entry.path();
        if path.extension().is_none_or(|extension| extension != "json") {
            continue;
        }
        let Some(record) = read_record(&path) else {
            continue;
        };
        if record["schema"] != RECORD_SCHEMA || record["harness"] != harness {
            continue;
        }
        let (Some(checked_at), Some(passed)) =
            (record["checked_at"].as_u64(), record["passed"].as_bool())
        else {
            continue;
        };
        // An offline pass proves less than the brokered check, so it never
        // reports the box healthy. An offline failure still counts.
        if passed && record["offline"] == Value::Bool(true) {
            continue;
        }
        if newest.is_none_or(|(seen, _)| checked_at > seen) {
            newest = Some((checked_at, passed));
        }
    }
    match newest {
        None => SelfCheck::Unrun,
        Some((_, true)) => SelfCheck::Passed,
        Some((_, false)) => SelfCheck::Failed,
    }
}

fn read_record(path: &Path) -> Option<Value> {
    let metadata = std::fs::symlink_metadata(path).ok()?;
    if !metadata.is_file() || metadata.len() > MAX_RECORD_BYTES {
        return None;
    }
    serde_json::from_slice(&std::fs::read(path).ok()?).ok()
}

#[cfg(test)]
#[path = "sandbox_mode_cli_tests.rs"]
mod tests;
