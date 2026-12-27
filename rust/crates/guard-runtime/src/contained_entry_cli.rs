//! `hol-guard sandbox entry`: turn contained entry on or off per harness.
//!
//! With contained entry on, a local command Guard cannot prove safe runs in
//! the workspace sandbox as issued instead of asking the person. It is on by
//! default only for the pairs on `DEFAULT_ON_PAIRS`. The gate lives in the Guard home
//! (`guard_command::contained_entry`), where the hook and the sink both read
//! it. This module only edits that file.
//! `hol-guard sandbox mode` is handed to `sandbox_mode_cli`, and `sandbox on`,
//! `off` and `status` to `sandbox_switch_cli`.

use std::collections::BTreeSet;
use std::io::Write;
use std::path::{Path, PathBuf};

use guard_command::contained_entry::{self, HARNESSES};
use guard_command::harness_identity::canonical_harness_id;
use serde_json::json;

pub(crate) const COMMAND: &str = "sandbox";

const SCHEMA: &str = "guard-contained-entry-cli.v1";

const USAGE: &str =
    "usage: hol-guard sandbox entry {on,off,status} [-h] [--guard-home GUARD_HOME] \
[--harness NAME] [--json]";

const HELP: &str = "\n\nRun local commands Guard cannot prove safe in the workspace sandbox, as \
issued, instead of asking.\nThe sandbox has no network, no home folder and no credential files. \
Commands that need them still ask.\n\n\
actions:\n\
  on       turn contained entry on for each --harness\n\
  off      turn it off for each --harness, or for every harness when none is named\n\
  status   print the harnesses it is on for\n\n\
options:\n\
  --guard-home DIR   Guard home that holds the setting\n\
  --harness NAME     harness to change (repeatable)\n\
  --json             print the result as JSON\n";

#[derive(Debug, PartialEq, Eq)]
enum Action {
    On,
    Off,
    Status,
}

#[derive(Debug, Default, PartialEq, Eq)]
struct Options {
    action: Option<Action>,
    guard_home: Option<PathBuf>,
    harnesses: BTreeSet<String>,
    json: bool,
    help: bool,
}

/// Run `sandbox` with the arguments after it; the process exit code.
pub(crate) fn run(argv: &[String]) -> i32 {
    #[cfg(unix)]
    if let Some(forwarded) = envelope_arguments(argv) {
        return crate::contained_workspace_sink::run_envelope(&forwarded);
    }
    if crate::sandbox_switch_cli::is_switch(argv) {
        return crate::sandbox_switch_cli::run(argv);
    }
    if let Some(index) = subcommand_index(argv).filter(|&index| argv[index] == "mode") {
        let mut rest = argv.to_vec();
        rest.remove(index);
        return crate::sandbox_mode_cli::run(&rest);
    }
    let stdout = std::io::stdout();
    let stderr = std::io::stderr();
    let (mut out, mut err) = (stdout.lock(), stderr.lock());
    match parse(argv) {
        Ok(options) if options.help => {
            let _ = out.write_all(format!("{USAGE}{HELP}").as_bytes());
            0
        }
        Ok(options) => {
            let host = Host {
                platform: PLATFORM,
                sandbox: guard_command::pretool::workspace_sandbox_available(),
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

/// The arguments of `sandbox envelope`, with the `--guard-home` the CLI
/// puts in front of the verb moved after it.
#[cfg(unix)]
fn envelope_arguments(argv: &[String]) -> Option<Vec<String>> {
    let (home, rest) = match argv {
        [flag, home, rest @ ..] if flag == "--guard-home" => (Some(home), rest),
        _ => (None, argv),
    };
    let [verb, rest @ ..] = rest else {
        return None;
    };
    if verb != crate::contained_workspace_sink::ENVELOPE_VERB {
        return None;
    }
    let mut forwarded = Vec::with_capacity(rest.len() + 2);
    if let Some(home) = home {
        forwarded.extend(["--guard-home".to_owned(), home.clone()]);
    }
    forwarded.extend(rest.iter().cloned());
    Some(forwarded)
}

/// Where the first word that is not an option or an option's value sits.
/// The public command puts `--guard-home DIR` ahead of the subcommand.
fn subcommand_index(argv: &[String]) -> Option<usize> {
    let mut index = 0;
    while let Some(item) = argv.get(index) {
        match item.as_str() {
            "--guard-home" | "--harness" => index += 2,
            option if option.starts_with('-') => index += 1,
            _ => return Some(index),
        }
    }
    None
}

fn parse(argv: &[String]) -> Result<Options, String> {
    let mut options = Options::default();
    let mut items = argv.iter();
    let mut entry = false;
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
                if !HARNESSES.contains(&name.as_str()) {
                    return Err(format!(
                        "unknown harness; choose from {}",
                        HARNESSES.join(", ")
                    ));
                }
                options.harnesses.insert(name);
            }
            "entry" if !entry => entry = true,
            "on" | "off" | "status" if entry && options.action.is_none() => {
                options.action = Some(match item.as_str() {
                    "on" => Action::On,
                    "off" => Action::Off,
                    _ => Action::Status,
                });
            }
            _ => return Err("unrecognized arguments".into()),
        }
    }
    if options.help {
        return Ok(options);
    }
    if options.action.is_none() {
        return Err("choose an action: entry on, entry off or entry status".into());
    }
    if options.action == Some(Action::On) && options.harnesses.is_empty() {
        return Err("entry on needs at least one --harness".into());
    }
    if options.guard_home.is_none() {
        return Err("--guard-home is required".into());
    }
    Ok(options)
}

/// This host's platform, as the status names it.
const PLATFORM: &str = if cfg!(target_os = "macos") {
    "macos"
} else if cfg!(target_os = "linux") {
    "linux"
} else if cfg!(windows) {
    "windows"
} else {
    "other"
};

/// Where the setting would take effect: the gate is per harness and lives on
/// one host, so the platform is the host's own, and the setting takes effect
/// only where the workspace sandbox runs.
pub(crate) struct Host {
    pub(crate) platform: &'static str,
    pub(crate) sandbox: bool,
}

fn execute(options: &Options, host: &Host, out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    let Some(home) = options.guard_home.as_deref() else {
        return 2;
    };
    match apply(options, home) {
        Ok(harnesses) => {
            let _ = if options.json {
                let effective: &[&String] = if host.sandbox {
                    &harnesses.iter().collect::<Vec<_>>()
                } else {
                    &[]
                };
                writeln!(
                    out,
                    "{}",
                    json!({
                        "schema": SCHEMA,
                        "status": "ok",
                        "harnesses": harnesses,
                        "platform": host.platform,
                        "sandbox_available": host.sandbox,
                        "effective": effective,
                    })
                )
            } else if harnesses.is_empty() {
                writeln!(out, "Contained entry is off for every harness.")
            } else if host.sandbox {
                writeln!(
                    out,
                    "Contained entry is on for: {}.",
                    harnesses.iter().cloned().collect::<Vec<_>>().join(", ")
                )
            } else {
                writeln!(
                    out,
                    "Contained entry is on for: {}, but the workspace sandbox does not run on this \
{} host, so those harnesses keep their reviews here.",
                    harnesses.iter().cloned().collect::<Vec<_>>().join(", "),
                    host.platform
                )
            };
            0
        }
        Err(error) => {
            let _ = if options.json {
                writeln!(
                    out,
                    "{}",
                    json!({"schema": SCHEMA, "status": "error", "code": error_code(&error)})
                )
            } else if error.kind() == std::io::ErrorKind::InvalidData {
                writeln!(
                    err,
                    "hol-guard sandbox: the saved setting failed its checks, so it was left \
unchanged. Make {} a private file you own, or remove it, then try again.",
                    contained_entry::GATE_FILE
                )
            } else {
                writeln!(
                    err,
                    "hol-guard sandbox: could not save the setting: {}",
                    error.kind()
                )
            };
            1
        }
    }
}

/// The JSON error code for a failed change.
fn error_code(error: &std::io::Error) -> &'static str {
    if error.kind() == std::io::ErrorKind::InvalidData {
        "contained_entry_gate_invalid"
    } else {
        "contained_entry_write_failed"
    }
}

/// Create the Guard home, private to its owner, when nothing is there.
pub(crate) fn ensure_guard_home(home: &Path) -> std::io::Result<()> {
    if std::fs::symlink_metadata(home).is_ok() {
        return Ok(());
    }
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(home)
}

/// Every spelling of each named harness. A hook may report itself as `omp` or
/// as `oh-my-pi`, so a choice for one name has to hold for the other: turning
/// only one off would leave the same agent on under its second name.
pub(crate) fn every_spelling<'a>(names: impl IntoIterator<Item = &'a str>) -> BTreeSet<String> {
    let mut spelled = BTreeSet::new();
    for name in names {
        spelled.insert(name.to_owned());
        if let Some(harness) = canonical_harness_id(name) {
            spelled.extend(
                HARNESSES
                    .iter()
                    .filter(|other| canonical_harness_id(other) == Some(harness))
                    .map(|other| (*other).to_owned()),
            );
        }
    }
    spelled
}

/// Apply the action and return the harnesses contained entry is on for.
/// `status` only reads: the gate is replaced by rename, so a read needs no
/// lock. `off` creates a Guard home that is not there, to record the choice. `on` clears a harness's earlier decline; `off` records one,
/// so a harness the user turned off stays off when its pair later qualifies.
fn apply(options: &Options, home: &Path) -> std::io::Result<BTreeSet<String>> {
    match options.action {
        Some(Action::Status) | None => return Ok(contained_entry::enabled_harnesses(home)),
        // A turn-off is a choice a later default must not undo, so it is
        // recorded even before anything else made the Guard home.
        Some(Action::Off) => ensure_guard_home(home)?,
        _ => {}
    }
    let named: BTreeSet<String> = if options.harnesses.is_empty() {
        HARNESSES
            .iter()
            .map(|harness| (*harness).to_owned())
            .collect()
    } else {
        every_spelling(options.harnesses.iter().map(String::as_str))
    };
    contained_entry::update(home, |current| {
        let mut next = current.clone();
        match options.action {
            Some(Action::On) => {
                next.harnesses.extend(named.iter().cloned());
                next.declined.retain(|harness| !named.contains(harness));
            }
            Some(Action::Off) => {
                next.harnesses.retain(|harness| !named.contains(harness));
                next.declined.extend(named.iter().cloned());
            }
            _ => return None,
        }
        Some(next)
    })?;
    Ok(contained_entry::enabled_harnesses(home))
}

#[cfg(test)]
#[path = "contained_entry_cli_tests.rs"]
mod tests;
