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
//!
//! On macOS, `--strict` runs the same envelope inside a Linux VM Guard
//! starts for the workspace (ADR 0033). The VM shares only the workspace,
//! the session directories and the Linux runtime; VM root mounts the
//! overlay, and the runtime inside runs this envelope with `--in-vm`.
//! `--check` runs the conformance probe as the harness and reports each
//! guarantee instead (GSB-T213).

use std::path::{Path, PathBuf};

use super::{Failure, Outcome, SANDBOX_UNAVAILABLE};

#[cfg(unix)]
#[path = "contained_workspace_sink_envelope_conformance.rs"]
pub(crate) mod conformance;
#[cfg(target_os = "linux")]
#[path = "contained_workspace_sink_envelope_session.rs"]
mod session;
#[cfg(unix)]
#[path = "contained_workspace_sink_envelope_signals.rs"]
mod signals;
#[cfg(unix)]
#[path = "contained_workspace_sink_envelope_strict.rs"]
mod strict;
#[cfg(target_os = "linux")]
#[path = "contained_workspace_sink_envelope_vm.rs"]
mod vm;

pub(crate) const VERB: &str = "envelope";

const USAGE: &str = "usage: hol-guard sandbox envelope --guard-home DIR --harness NAME \
[--strict --linux-runtime DIR] [--check] [--state DIR]... [--config FILE]... \
[--exec-root DIR]... [--pass-env NAME]... -- COMMAND [ARG]...";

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
    /// Environment variables the command's own configuration declares, kept
    /// from the launcher's environment beside the fixed few (GSR-T065).
    pass_env: Vec<String>,
    /// Run in the strict provider's VM (macOS, ADR 0033).
    strict: bool,
    /// The Linux Guard runtime the strict VM shares read-only.
    linux_runtime: Option<PathBuf>,
    /// Run the conformance probe instead of the harness (GSB-T213).
    check: bool,
    /// Inside the strict VM: the session directory the host shares.
    in_vm: Option<PathBuf>,
    /// Inside the strict VM: the host user's ids, which the box maps to.
    host_ids: Option<(u32, u32)>,
    command: Vec<String>,
}

fn ids(value: &str) -> Result<(u32, u32), String> {
    let parsed = value
        .split_once(':')
        .and_then(|(uid, gid)| Some((uid.parse().ok()?, gid.parse().ok()?)));
    match parsed {
        Some((uid, gid)) if uid > 0 && gid > 0 => Ok((uid, gid)),
        _ => Err("--host-ids takes UID:GID of a user other than root".into()),
    }
}

/// One environment variable name a configuration declares. Guard's own
/// variables are never passed on this way.
fn declared_name(value: &str) -> Result<String, String> {
    let mut characters = value.chars();
    let named = characters
        .next()
        .is_some_and(|first| first.is_ascii_alphabetic() || first == '_')
        && characters.all(|next| next.is_ascii_alphanumeric() || next == '_')
        && !value.starts_with("HOL_GUARD_");
    if named {
        Ok(value.to_owned())
    } else {
        Err("--pass-env takes the name of an environment variable".into())
    }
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
        match item.as_str() {
            "--strict" if !options.strict => {
                options.strict = true;
                continue;
            }
            "--check" if !options.check => {
                options.check = true;
                continue;
            }
            _ => {}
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
            "--pass-env" => options.pass_env.push(declared_name(&value)?),
            "--linux-runtime" if options.linux_runtime.is_none() => {
                options.linux_runtime = Some(PathBuf::from(value));
            }
            "--in-vm" if options.in_vm.is_none() => options.in_vm = Some(PathBuf::from(value)),
            "--host-ids" if options.host_ids.is_none() => options.host_ids = Some(ids(&value)?),
            _ => return Err("unrecognized arguments".into()),
        }
    }
    options.harness = harness.ok_or("--harness is required")?;
    if options.in_vm.is_some() {
        // Inside the VM there is no Guard home: the host keeps it.
        if guard_home.is_some() || options.host_ids.is_none() || options.strict {
            return Err("--in-vm takes --host-ids and no Guard home".into());
        }
    } else {
        options.guard_home = guard_home.ok_or("--guard-home is required")?;
        if options.host_ids.is_some() {
            return Err("--host-ids is for --in-vm only".into());
        }
    }
    if options.linux_runtime.is_some() != options.strict {
        return Err("--strict and --linux-runtime go together".into());
    }
    if options.check {
        // The probe is the harness; a command of the caller's never runs.
        if !options.command.is_empty() {
            return Err("--check runs its own probe; name no command".into());
        }
    } else if options.command.is_empty() {
        return Err("name the harness command after --".into());
    }
    Ok(options)
}

/// Whether the envelope's own options, before the harness command, ask for
/// help. A `--help` after the command is the harness's.
fn asks_for_help(argv: &[String]) -> bool {
    let mut items = argv.iter();
    while let Some(item) = items.next() {
        match item.as_str() {
            "--help" | "-h" => return true,
            "--" => return false,
            "--strict" | "--check" => {}
            flag if flag.starts_with('-') => {
                items.next();
            }
            _ => return false,
        }
    }
    false
}

/// Run `sandbox envelope` with the arguments after it; the process exit
/// code: the harness's own, or 126 when the envelope could not start.
pub(crate) fn run(argv: &[String]) -> i32 {
    if asks_for_help(argv) {
        println!("{USAGE}");
        return 0;
    }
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
    if options.strict {
        return Err(Failure::new(
            SANDBOX_UNAVAILABLE,
            "The strict provider is not built for Linux yet; run the envelope without --strict. \
             Nothing was started.",
        ));
    }
    match &options.in_vm {
        Some(_) => vm::run(options),
        None => session::run(options),
    }
}

#[cfg(target_os = "macos")]
fn launch(options: &Options) -> Outcome<i32> {
    if options.strict {
        return strict::run(options);
    }
    Err(Failure::new(
        SANDBOX_UNAVAILABLE,
        "On macOS the session envelope runs only in the strict provider's VM; add --strict \
         and --linux-runtime. Nothing was started.",
    ))
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn launch(_options: &Options) -> Outcome<i32> {
    Err(Failure::new(
        SANDBOX_UNAVAILABLE,
        "The session envelope runs on Linux and macOS only; nothing was started.",
    ))
}

/// The harness's environment: a few names from the launcher's, the egress
/// variables with the certificate files at their path inside, and the hook
/// socket.
#[cfg(unix)]
pub(super) fn environment(
    passed: &[&str],
    egress: Option<&super::egress::Egress>,
    trust: &Path,
) -> Outcome<Vec<(String, String)>> {
    use guard_command::restricted_pytest::{ENVELOPE_HOOK_SOCKET, ENVELOPE_TRUST_DIR};
    let mut environment = std::collections::BTreeMap::new();
    for name in passed {
        if let Ok(value) = std::env::var(name) {
            environment.insert((*name).to_owned(), value);
        }
    }
    if let Some(egress) = egress {
        egress
            .apply(trust, &mut environment)
            .map_err(|_| super::unavailable("trust_files"))?;
        let host = super::path_text(trust)?;
        for value in environment.values_mut() {
            if let Some(rest) = value.strip_prefix(&host) {
                *value = format!("{ENVELOPE_TRUST_DIR}{rest}");
            }
        }
    }
    environment.insert(
        "HOL_GUARD_ENVELOPE_HOOK_SOCKET".to_owned(),
        ENVELOPE_HOOK_SOCKET.to_owned(),
    );
    Ok(environment.into_iter().collect())
}

#[cfg(test)]
#[path = "contained_workspace_sink_envelope_tests.rs"]
mod tests;
