//! The contained-entry gate.
//!
//! Contained entry sends a local command Guard could not prove safe into the
//! workspace sandbox as the agent issued it, instead of asking the user. It
//! takes effect for a harness only on a host where the workspace sandbox
//! runs. Every other harness keeps the review model unchanged.
//!
//! A harness is on when the user turned it on, or when its pair with this
//! platform is on by default ([`DEFAULT_ON_PAIRS`],
//! GSB-T233) and the user has not turned it off. Turning a harness off records
//! it as declined, so a later qualification never turns it back on.
//!
//! The gate is one small file in the Guard home, `contained-entry-v1.json`:
//!
//! ```json
//! {"schema": "guard.contained-entry.v1", "harnesses": ["claude-code"], "declined": ["codex"]}
//! ```
//!
//! A Guard home used by a build that did not record a turn-off keeps that
//! choice: see [`EARLIER_LOCK_FILE`].
//!
//! The sandbox denies the Guard home to every contained run, and the file is
//! read without following links. A missing file leaves every harness at its
//! default. A file that is linked, larger than the cap, writable by another
//! user, owned by another user, or malformed reads as off for every harness,
//! so a damaged gate never widens what runs.

use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// The gate file's name inside the Guard home.
pub const GATE_FILE: &str = "contained-entry-v1.json";
/// The gate file's schema.
pub const GATE_SCHEMA: &str = "guard.contained-entry.v1";
const MAX_GATE_BYTES: u64 = 4096;
const LOCK_FILE: &str = ".contained-entry-v1.lock";
/// The lock that builds up to 3.63.0a184 took for a change and never
/// removed. The first of them removed the gate when the user turned the last
/// harness off, so this file with no gate beside it is all that choice left.
pub const EARLIER_LOCK_FILE: &str = ".contained-entry-v1.json.lock";

/// The receipt sentence for a command whose check against the user's command
/// rules ran out of time. The sandbox runs it only after a second check that
/// finishes agrees, so the sink refuses a launch whose own receipt still
/// carries this sentence.
pub const UNFINISHED_ENTRY_REASON: &str = concat!(
    "HOL Guard runs this command as issued in its workspace sandbox once it finishes ",
    "checking it against your command rules, without network, home folder or credential files, ",
    "so work outside the workspace fails there with an ordinary error.",
);

/// The payload field a hook adapter sets, to `true`, on a call it cannot
/// route into Guard's sink. The call keeps its review. A harness that sets it
/// itself only asks to be reviewed.
pub const UNREACHABLE_FIELD: &str = "guard_contained_entry_unavailable";

/// The harnesses whose hooks can route a call into the sandbox sink, by the
/// harness key the hook reports. Only these can be named in the gate.
pub const HARNESSES: [&str; 9] = [
    "claude-code",
    "codex",
    "cursor",
    "grok",
    "oh-my-pi",
    "omp",
    "pi",
    "qoder",
    "zcode",
];

/// The gate document.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Gate {
    pub schema: String,
    /// Harnesses the user turned on.
    pub harnesses: BTreeSet<String>,
    /// Harnesses the user turned off, which stay off when their pair qualifies.
    #[serde(default)]
    pub declined: BTreeSet<String>,
}

impl Gate {
    /// A gate that turns `harnesses` on, or `None` when one is not a routed harness.
    pub fn new(harnesses: BTreeSet<String>) -> Option<Self> {
        Self::with_declined(harnesses, BTreeSet::new())
    }

    /// A gate that turns `harnesses` on and keeps `declined` off, or `None`
    /// when a name is not a routed harness or sits in both sets.
    pub fn with_declined(harnesses: BTreeSet<String>, declined: BTreeSet<String>) -> Option<Self> {
        let routed = |set: &BTreeSet<String>| {
            set.iter()
                .all(|harness| HARNESSES.contains(&harness.as_str()))
        };
        (routed(&harnesses) && routed(&declined) && harnesses.is_disjoint(&declined)).then(|| {
            Self {
                schema: GATE_SCHEMA.to_owned(),
                harnesses,
                declined,
            }
        })
    }

    /// Whether this gate leaves contained entry on for `harness`, given
    /// whether the harness is on by default here.
    #[must_use]
    pub fn turns_on(&self, harness: &str, on_by_default: bool) -> bool {
        self.harnesses.contains(harness) || (on_by_default && !self.declined.contains(harness))
    }
}

/// Pairs on which contained entry is on when the user has not chosen
/// (GSB-T233). A pair is listed only once the release gate holds on the
/// commit that lists it: Guard's own stop fires for every original Gauntlet
/// protection case with the sandbox on as with it off.
///
/// Listing a pair here does not label it `enforced`. That label reads its
/// own list in the mode resolver (`ENFORCED_PAIRS`), so default-on never claims
/// more than the evidence supports (GSR-T019).
///
/// The list lives here, beside the gate, because the build crate compiles
/// this file on its own.
///
/// Only the hooks whose delivery into Guard's sink a live lane has run. Oh My
/// Pi and Codex have no live lane on Linux, Codex has none on Windows, Oh My Pi
/// has no sink there, and the other harnesses have a hook route but no contained lane. A Linux host where the box cannot
/// start keeps its reviews. The Windows box starts no shell: a command its step reader cannot read keeps
/// its review there (ADR 0031).
pub const DEFAULT_ON_PAIRS: [(&str, guard_contracts::HarnessPlatform); 6] = [
    ("claude-code", guard_contracts::HarnessPlatform::Linux),
    ("claude-code", guard_contracts::HarnessPlatform::Macos),
    ("claude-code", guard_contracts::HarnessPlatform::Windows),
    ("codex", guard_contracts::HarnessPlatform::Macos),
    ("oh-my-pi", guard_contracts::HarnessPlatform::Macos),
    ("omp", guard_contracts::HarnessPlatform::Macos),
];

/// Whether contained entry is on for `harness` when the user has not chosen:
/// its pair with this platform is on the default-on list.
#[must_use]
pub fn on_by_default(harness: &str) -> bool {
    host_platform().is_some_and(|platform| qualified_on(harness, platform, &DEFAULT_ON_PAIRS))
}

/// The platform this build runs on, matching the enforcement mode resolver.
fn host_platform() -> Option<guard_contracts::HarnessPlatform> {
    use guard_contracts::HarnessPlatform;
    if cfg!(target_os = "macos") {
        Some(HarnessPlatform::Macos)
    } else if cfg!(target_os = "linux") {
        Some(HarnessPlatform::Linux)
    } else if cfg!(windows) {
        Some(HarnessPlatform::Windows)
    } else {
        None
    }
}

/// Whether `pairs` lists `harness` on `platform`.
pub(crate) fn qualified_on(
    harness: &str,
    platform: guard_contracts::HarnessPlatform,
    pairs: &[(&str, guard_contracts::HarnessPlatform)],
) -> bool {
    pairs
        .iter()
        .any(|(qualified, on)| *qualified == harness && *on == platform)
}

/// The Guard home as it sits inside `workspace`, when it does. The workspace
/// grant would cover it there, so each backend withholds it from the run:
/// unreadable, unwritable, and with no directory above it that can be
/// renamed. A Guard home equal to the workspace is returned as well, which
/// every write-denial check refuses, so such a launch never starts.
pub fn guard_home_within(workspace: &Path, guard_home: &Path) -> Option<PathBuf> {
    let canonical = std::fs::canonicalize(guard_home).unwrap_or_else(|_| guard_home.to_path_buf());
    (canonical.is_absolute() && canonical.starts_with(workspace)).then_some(canonical)
}

/// The gate file's path under `guard_home`.
pub fn gate_path(guard_home: &Path) -> PathBuf {
    guard_home.join(GATE_FILE)
}

/// The gate as stored, or `None` when it is absent or fails any check. A
/// file without `declined` was written before every choice was recorded, so
/// each harness it does not name stays off.
pub fn read(guard_home: &Path) -> Option<Gate> {
    let text = read_private(&gate_path(guard_home), MAX_GATE_BYTES)?;
    let mut gate: Gate = serde_json::from_str(&text).ok()?;
    (gate.schema == GATE_SCHEMA).then_some(())?;
    let stored: serde_json::Value = serde_json::from_str(&text).ok()?;
    if stored.get("declined").is_none() {
        gate.declined = every_harness_but(&gate.harnesses);
    }
    Gate::with_declined(gate.harnesses, gate.declined)
}

fn every_harness_but(on: &BTreeSet<String>) -> BTreeSet<String> {
    HARNESSES
        .iter()
        .map(|harness| (*harness).to_owned())
        .filter(|harness| !on.contains(harness))
        .collect()
}

/// The gate that applies under `guard_home`: the stored one; with no file, an
/// empty one, or one that declines every harness beside the earlier lock; or
/// `None` when a file is there but fails a check.
pub fn effective(guard_home: &Path) -> Option<Gate> {
    match std::fs::symlink_metadata(gate_path(guard_home)) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let mut gate = Gate::new(BTreeSet::new())?;
            if std::fs::symlink_metadata(guard_home.join(EARLIER_LOCK_FILE)).is_ok() {
                gate.declined = every_harness_but(&gate.harnesses);
            }
            Some(gate)
        }
        _ => read(guard_home),
    }
}

/// Whether contained entry is on for `harness` under `guard_home`. A missing
/// Guard home, as in a literal context, and a damaged gate read as off.
pub fn enabled(guard_home: Option<&Path>, harness: &str) -> bool {
    guard_home
        .and_then(effective)
        .is_some_and(|gate| gate.turns_on(harness, on_by_default(harness)))
}

/// Every harness contained entry is on for under `guard_home`.
pub fn enabled_harnesses(guard_home: &Path) -> BTreeSet<String> {
    effective(guard_home)
        .map(|gate| {
            HARNESSES
                .iter()
                .filter(|harness| gate.turns_on(harness, on_by_default(harness)))
                .map(|harness| (*harness).to_owned())
                .collect()
        })
        .unwrap_or_default()
}

/// Store `gate` under `guard_home`, readable and writable by the owner only.
/// The write goes to a new file beside the gate and is renamed over it, so a
/// reader sees the old gate or the new one, never a partial file.
pub fn write(guard_home: &Path, gate: &Gate) -> std::io::Result<()> {
    let mut text = serde_json::to_vec(gate).map_err(std::io::Error::other)?;
    text.push(b'\n');
    let target = gate_path(guard_home);
    let staged = guard_home.join(format!(".{GATE_FILE}.{}", std::process::id()));
    let _ = std::fs::remove_file(&staged);
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let written = options.open(&staged).and_then(|mut file| {
        owner_only(&file)?;
        file.write_all(&text)?;
        file.sync_all()
    });
    match written.and_then(|()| std::fs::rename(&staged, &target)) {
        Ok(()) => Ok(()),
        Err(error) => {
            let _ = std::fs::remove_file(&staged);
            Err(error)
        }
    }
}

/// Read the gate, let `change` compute the next one, then store it, clearing
/// the gate when it names no harness, all under one lock beside the gate. Two
/// processes changing different harnesses therefore never lose one another's
/// update. `change` returning `None` leaves the gate as it is. The gate as it
/// stands afterwards is returned. A gate that is there but fails a check is
/// an `InvalidData` error and is left in place.
pub fn update(
    guard_home: &Path,
    change: impl FnOnce(&Gate) -> Option<Gate>,
) -> std::io::Result<Gate> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let lock = options.open(guard_home.join(LOCK_FILE))?;
    owner_only(&lock)?;
    fs2::FileExt::lock_exclusive(&lock)?;
    // A gate that is there but fails a check still holds the user's choices;
    // replacing it would drop a recorded decline, so the change is refused.
    let current = effective(guard_home).ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "contained entry gate failed its checks",
        )
    })?;
    let Some(next) = change(&current) else {
        return Ok(current);
    };
    let gate = Gate::with_declined(next.harnesses, next.declined)
        .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
    if gate.harnesses.is_empty() && gate.declined.is_empty() {
        clear(guard_home)?;
    } else {
        write(guard_home, &gate)?;
    }
    Ok(gate)
}

/// Mark the hook payload `data`, a JSON object, as one that cannot be routed
/// into the sink. The mark goes last, where it wins over a copy the payload
/// already carried.
pub fn mark_unreachable(data: &mut String) {
    let Some(end) = data.rfind('}') else {
        return;
    };
    let comma = if data[..end].trim_end().ends_with('{') {
        ""
    } else {
        ", "
    };
    data.insert_str(end, &format!("{comma}\"{UNREACHABLE_FIELD}\": true"));
}

/// Set the file's mode to owner read and write through its descriptor. The
/// mode passed at open is narrowed by the umask, which may drop the owner's
/// own read bit and leave a gate nobody reads back.
fn owner_only(file: &std::fs::File) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        if file.metadata()?.permissions().mode() & 0o777 != 0o600 {
            return Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied));
        }
    }
    #[cfg(not(unix))]
    let _ = file;
    Ok(())
}

/// Remove the gate. Removing a gate that is not there succeeds.
pub fn clear(guard_home: &Path) -> std::io::Result<()> {
    match std::fs::remove_file(gate_path(guard_home)) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(error),
        _ => Ok(()),
    }
}

/// The file's text when it is a regular file of the current user that no
/// other user can write, within `cap` bytes, opened without following links.
pub(crate) fn read_private(path: &Path, cap: u64) -> Option<String> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = options.open(path).ok()?;
    let metadata = file.metadata().ok()?;
    if !metadata.is_file() || metadata.len() > cap {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let user = nix::unistd::geteuid().as_raw();
        if metadata.uid() != user || metadata.mode() & 0o022 != 0 {
            return None;
        }
    }
    let mut text = String::new();
    file.take(cap + 1).read_to_string(&mut text).ok()?;
    (text.len() as u64 <= cap).then_some(text)
}

/// The variable that switches the runtime's own sink off.
pub const RUNTIME_SINK_SWITCH: &str = "HOL_GUARD_NATIVE_CONTAINED_SINK";

/// Whether `value` of [`RUNTIME_SINK_SWITCH`] switches that sink off. Only
/// that sink launches a call as contained entry admits it, so with it off
/// nothing enters and each command keeps the decision it had, except where
/// [`entry_needs_runtime_sink`] says otherwise.
pub fn runtime_sink_off(value: Option<&std::ffi::OsStr>) -> bool {
    value.is_some_and(|value| value == "0")
}

/// Whether switching that sink off leaves a call with no launcher that runs it
/// as contained entry admits it. On Windows Guard's Python launcher does.
pub fn entry_needs_runtime_sink(value: Option<&std::ffi::OsStr>) -> bool {
    !cfg!(windows) && runtime_sink_off(value)
}

/// Whether the call is one command of a command-line browser driver. The browser rules judge what it
/// does to the browser, and the browser runs outside the sandbox, so the sandbox would only hide
/// the question the person has to answer.
#[cfg(not(guard_source_bootstrap))]
pub(crate) fn drives_a_browser(payload: &serde_json::Value) -> bool {
    crate::browser_cli_driver::cli_browser_call(payload).is_some()
}

#[cfg(guard_source_bootstrap)]
pub(crate) fn drives_a_browser(_payload: &serde_json::Value) -> bool {
    false
}

#[cfg(test)]
#[path = "contained_entry_tests.rs"]
mod tests;
