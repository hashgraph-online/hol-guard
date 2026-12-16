//! `hol-guard sandbox envelope`: run a harness session in the Linux session
//! envelope (ADR 0032).
//!
//! The harness starts inside one bubblewrap box that lasts the session, with
//! the workspace as the lower layer of an overlay at its own path. Calls run
//! as issued inside it. The launcher syncs the upper layer back to the
//! workspace through `sync_session_overlay` after each tool call the hook
//! socket reports, on a quiet timer, and once the harness exits. Every change
//! is checked; a held or conflicting change stays in the upper layer, and the
//! session directory that holds it is kept.

use std::path::PathBuf;

use super::Outcome;
#[cfg(not(target_os = "linux"))]
use super::{Failure, SANDBOX_UNAVAILABLE};

#[cfg(target_os = "linux")]
#[path = "contained_workspace_sink_envelope_session.rs"]
mod session;

pub(crate) const VERB: &str = "envelope";

const USAGE: &str = "usage: hol-guard sandbox envelope --guard-home DIR --harness NAME \
[--state DIR]... [--config FILE]... [--exec-root DIR]... -- COMMAND [ARG]...";

#[derive(Debug, Default, PartialEq, Eq)]
struct Options {
    guard_home: PathBuf,
    harness: String,
    /// The harness's state directories, bound read-write.
    state_dirs: Vec<PathBuf>,
    /// The harness's configuration files, bound read-only.
    config_files: Vec<PathBuf>,
    /// Directories outside the workspace the harness executes from.
    exec_roots: Vec<PathBuf>,
    command: Vec<String>,
}

fn parse(argv: &[String]) -> Result<Options, String> {
    let mut options = Options::default();
    let mut guard_home = None;
    let mut harness = None;
    let mut items = argv.iter();
    while let Some(item) = items.next() {
        // The command starts after `--`, or at the first word that is no
        // option, since a caller may drop the `--`.
        if item == "--" || !item.starts_with('-') {
            let first = (item != "--").then(|| item.clone());
            options.command = first.into_iter().chain(items.by_ref().cloned()).collect();
            break;
        }
        let value = items
            .next()
            .filter(|value| !value.is_empty())
            .cloned()
            .ok_or_else(|| format!("{item} needs a value"))?;
        match item.as_str() {
            "--guard-home" if guard_home.is_none() => guard_home = Some(PathBuf::from(value)),
            "--harness" if harness.is_none() => {
                if !guard_command::contained_entry::HARNESSES.contains(&value.as_str()) {
                    return Err("unknown harness".into());
                }
                harness = Some(value);
            }
            "--state" => options.state_dirs.push(PathBuf::from(value)),
            "--config" => options.config_files.push(PathBuf::from(value)),
            "--exec-root" => options.exec_roots.push(PathBuf::from(value)),
            _ => return Err("unrecognized arguments".into()),
        }
    }
    options.guard_home = guard_home.ok_or("--guard-home is required")?;
    options.harness = harness.ok_or("--harness is required")?;
    if options.command.is_empty() {
        return Err("name the harness command after --".into());
    }
    Ok(options)
}

/// Run `sandbox envelope` with the arguments after it; the process exit
/// code: the harness's own, or 126 when the envelope could not start.
pub(crate) fn run(argv: &[String]) -> i32 {
    let options = match parse(argv) {
        Ok(options) => options,
        Err(message) => {
            eprintln!("{USAGE}");
            eprintln!("hol-guard sandbox: error: {message}");
            return 2;
        }
    };
    match launch(&options) {
        Ok(code) => code,
        Err(failure) => {
            eprintln!("hol-guard sandbox: {}: {}", failure.reason, failure.message);
            failure.exit_code
        }
    }
}

#[cfg(target_os = "linux")]
fn launch(options: &Options) -> Outcome<i32> {
    session::run(options)
}

#[cfg(not(target_os = "linux"))]
fn launch(_options: &Options) -> Outcome<i32> {
    Err(Failure::new(
        SANDBOX_UNAVAILABLE,
        "The session envelope runs on Linux only; nothing was started.",
    ))
}

#[cfg(test)]
#[path = "contained_workspace_sink_envelope_tests.rs"]
mod tests;
