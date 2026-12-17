//! The contained-entry gate.
//!
//! Contained entry sends a local command Guard could not prove safe into the
//! workspace sandbox as the agent issued it, instead of asking the user. It
//! stays off until the user turns it on for a harness, and it takes effect
//! for that harness only on a host where the workspace sandbox runs. Every
//! other harness keeps the review model unchanged.
//!
//! The gate is one small file in the Guard home, `contained-entry-v1.json`:
//!
//! ```json
//! {"schema": "guard.contained-entry.v1", "harnesses": ["claude-code"]}
//! ```
//!
//! The sandbox denies the Guard home to every contained run, and the file is
//! read without following links. A file that is missing, linked, larger than
//! the cap, writable by another user, owned by another user, or malformed
//! reads as off, so a damaged gate never widens what runs.

use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// The gate file's name inside the Guard home.
pub const GATE_FILE: &str = "contained-entry-v1.json";
/// The gate file's schema.
pub const GATE_SCHEMA: &str = "guard.contained-entry.v1";
const MAX_GATE_BYTES: u64 = 4096;

/// The receipt sentence for a command whose check against the user's command
/// rules ran out of time. The sandbox runs it only after a second check that
/// finishes agrees, so the sink refuses a launch whose own receipt still
/// carries this sentence.
pub const UNFINISHED_ENTRY_REASON: &str = concat!(
    "HOL Guard runs this command as issued in its workspace sandbox once it finishes ",
    "checking it against your command rules, without network, home folder or credential files, ",
    "so work outside the workspace fails there with an ordinary error.",
);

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
    pub harnesses: BTreeSet<String>,
}

impl Gate {
    /// A gate that names `harnesses`, or `None` when one is not a routed harness.
    pub fn new(harnesses: BTreeSet<String>) -> Option<Self> {
        harnesses
            .iter()
            .all(|harness| HARNESSES.contains(&harness.as_str()))
            .then(|| Self {
                schema: GATE_SCHEMA.to_owned(),
                harnesses,
            })
    }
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

/// The gate as stored, or `None` when it is absent or fails any check.
pub fn read(guard_home: &Path) -> Option<Gate> {
    let text = read_private(&gate_path(guard_home), MAX_GATE_BYTES)?;
    let gate: Gate = serde_json::from_str(&text).ok()?;
    (gate.schema == GATE_SCHEMA).then_some(())?;
    Gate::new(gate.harnesses)
}

/// Whether contained entry is on for `harness` under `guard_home`. A missing
/// Guard home, as in a literal context, reads as off.
pub fn enabled(guard_home: Option<&Path>, harness: &str) -> bool {
    guard_home
        .and_then(read)
        .is_some_and(|gate| gate.harnesses.contains(harness))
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

/// Read the gate's harnesses, let `change` compute the next set, then store it,
/// clearing the gate when the set is empty, all under one lock beside the
/// gate. Two processes changing different harnesses therefore never lose
/// one another's update. `change` returning `None` leaves the gate as it is.
/// The set the gate holds afterwards is returned.
pub fn update(
    guard_home: &Path,
    change: impl FnOnce(&BTreeSet<String>) -> Option<BTreeSet<String>>,
) -> std::io::Result<BTreeSet<String>> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let lock = options.open(guard_home.join(format!(".{GATE_FILE}.lock")))?;
    owner_only(&lock)?;
    fs2::FileExt::lock_exclusive(&lock)?;
    let current = read(guard_home)
        .map(|gate| gate.harnesses)
        .unwrap_or_default();
    let Some(next) = change(&current) else {
        return Ok(current);
    };
    if next.is_empty() {
        clear(guard_home)?;
    } else {
        let gate = Gate::new(next.clone())
            .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
        write(guard_home, &gate)?;
    }
    Ok(next)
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

#[cfg(test)]
#[path = "contained_entry_tests.rs"]
mod tests;
