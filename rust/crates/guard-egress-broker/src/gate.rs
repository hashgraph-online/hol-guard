//! The egress-broker gate.
//!
//! The broker gives a contained run a mediated network: pinned hosts, bounded
//! reads from unknown hosts, and nothing else. It stays off until the user
//! turns it on for a harness. With it off, a contained run keeps the sandbox's
//! deny-everything network, as before.
//!
//! The gate is one small file in the Guard home, `egress-broker-v1.json`:
//!
//! ```json
//! {"schema": "guard.egress-broker.v1", "harnesses": ["claude-code"],
//!  "profile": "standard", "development_ports": [5173]}
//! ```
//!
//! The sandbox denies the Guard home to every contained run, and the file is
//! read without following links. A file that is missing, linked, larger than
//! the cap, writable by another user, owned by another user, or malformed
//! reads as off. Off is the network the sandbox already had, so a damaged gate
//! never widens what a box can reach.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::{Path, PathBuf};

use guard_contracts::CredentialFamilyV1;
use serde::{Deserialize, Serialize};

use crate::policy::Profile;

/// The gate file's name inside the Guard home.
pub const GATE_FILE: &str = "egress-broker-v1.json";
/// The gate file's schema.
pub const GATE_SCHEMA: &str = "guard.egress-broker.v1";
const MAX_GATE_BYTES: u64 = 4096;
/// The most development ports one gate pins (T073).
pub const MAX_DEVELOPMENT_PORTS: usize = 16;
/// The most protected-branch patterns a gate holds.
pub const MAX_PROTECTED_REFS: usize = 64;
const MAX_PROTECTED_REF_BYTES: usize = 255;
/// The most workspace secrets a gate binds to a destination.
pub const MAX_SECRET_DESTINATIONS: usize = 32;
/// The longest harness key the gate accepts.
const MAX_HARNESS_BYTES: usize = 64;

/// The gate document.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Gate {
    pub schema: String,
    pub harnesses: BTreeSet<String>,
    #[serde(default)]
    pub profile: Profile,
    #[serde(default)]
    pub development_ports: BTreeSet<u16>,
    /// Credential families the broker lends (GSB-T081). Off unless named.
    #[serde(default)]
    pub credentials: BTreeSet<CredentialFamilyV1>,
    /// Branch patterns the git outbox holds a push to, on top of what the
    /// remote itself protects (GSB-T095). `*` stands for one path segment's
    /// worth of characters and `**` for any run. Left out when empty, like
    /// `credentials`.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub protected_refs: BTreeSet<String>,
    /// Workspace environment variables the box holds as a placeholder, each
    /// with the one host the broker exchanges it at (GSB-T192). A variable
    /// not named here is leased, or withheld under the strict profile.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub secret_destinations: BTreeMap<String, String>,
    /// No person answers reviews on this host, such as a CI runner
    /// (GSB-T125). A held effect is then released only by a saved answer or a
    /// mission grant issued ahead of time, and refused otherwise. Left out
    /// when off; a build that predates it rejects a gate that sets it, which
    /// reads as the broker being off.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unattended: bool,
    /// Whether package downloads from a pinned registry are checked against
    /// the lockfiles and the package verdict cache at fetch time
    /// (GSB-T180). Off until a verdict feed fills the cache: with an empty
    /// cache every package a lockfile does not pin is held.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub package_verdicts: bool,
}

impl Gate {
    /// A gate for `harnesses`, or `None` when a harness key or a port is not
    /// one the gate can hold.
    pub fn new(
        harnesses: BTreeSet<String>,
        profile: Profile,
        development_ports: BTreeSet<u16>,
    ) -> Option<Self> {
        let keys = harnesses.iter().all(|harness| harness_key(harness));
        let ports =
            development_ports.len() <= MAX_DEVELOPMENT_PORTS && !development_ports.contains(&0);
        (keys && ports).then(|| Self {
            schema: GATE_SCHEMA.to_owned(),
            harnesses,
            profile,
            development_ports,
            credentials: BTreeSet::new(),
            protected_refs: BTreeSet::new(),
            secret_destinations: BTreeMap::new(),
            unattended: false,
            package_verdicts: false,
        })
    }

    /// This gate, on a host where nobody answers reviews when `unattended`.
    pub fn with_unattended(mut self, unattended: bool) -> Self {
        self.unattended = unattended;
        self
    }

    /// This gate, lending the credential families `credentials` names.
    pub fn with_credentials(mut self, credentials: BTreeSet<CredentialFamilyV1>) -> Self {
        self.credentials = credentials;
        self
    }

    /// This gate, checking package downloads at fetch time when `on`.
    pub fn with_package_verdicts(mut self, on: bool) -> Self {
        self.package_verdicts = on;
        self
    }

    /// This gate, holding pushes to branches `patterns` names, or `None`
    /// when a pattern is not one the gate can hold.
    pub fn with_protected_refs(mut self, patterns: BTreeSet<String>) -> Option<Self> {
        let plain = patterns.len() <= MAX_PROTECTED_REFS
            && patterns
                .iter()
                .all(|pattern| protected_ref_pattern(pattern));
        plain.then(|| {
            self.protected_refs = patterns;
            self
        })
    }

    /// This gate, exchanging each named variable at its host, or `None` when
    /// a name is not a variable name or a host is not a public host name.
    pub fn with_secret_destinations(mut self, bound: BTreeMap<String, String>) -> Option<Self> {
        let plain = bound.len() <= MAX_SECRET_DESTINATIONS
            && bound.iter().all(|(name, host)| {
                crate::environment_file::valid_name(name) && secret_destination(host)
            });
        plain.then(|| {
            self.secret_destinations = bound;
            self
        })
    }

    /// The profile and development ports for `harness`, when the broker is on
    /// for it.
    pub fn for_harness(&self, harness: &str) -> Option<(Profile, Vec<u16>)> {
        self.harnesses.contains(harness).then(|| {
            (
                self.profile,
                self.development_ports.iter().copied().collect(),
            )
        })
    }
}

/// A branch pattern as the gate holds it: a short run of printable ASCII
/// with no space, backslash or `..`, and no leading or trailing `/`.
fn protected_ref_pattern(pattern: &str) -> bool {
    !pattern.is_empty()
        && pattern.len() <= MAX_PROTECTED_REF_BYTES
        && pattern.bytes().all(|b| b.is_ascii_graphic() && b != b'\\')
        && !pattern.contains("..")
        && !pattern.starts_with('/')
        && !pattern.ends_with('/')
}

/// A secret destination as the gate holds it: a public host name, written
/// as the broker reads it.
fn secret_destination(text: &str) -> bool {
    match crate::host::Host::parse(text) {
        Some(host @ crate::host::Host::Name(_)) => !host.is_local() && host.to_string() == text,
        _ => false,
    }
}

/// A harness key as hooks report it: short, lowercase-safe ASCII.
pub fn harness_key(harness: &str) -> bool {
    !harness.is_empty()
        && harness.len() <= MAX_HARNESS_BYTES
        && harness
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

/// The gate file's path under `guard_home`.
pub fn gate_path(guard_home: &Path) -> PathBuf {
    guard_home.join(GATE_FILE)
}

/// The gate as stored, or `None` when it is absent or fails any check.
pub fn read(guard_home: &Path) -> Option<Gate> {
    let text = read_private(&gate_path(guard_home), MAX_GATE_BYTES)?;
    checked(serde_json::from_str(&text).ok()?)
}

/// `gate` when it passes every check `read` applies: the schema, each harness
/// key and the development ports.
fn checked(gate: Gate) -> Option<Gate> {
    (gate.schema == GATE_SCHEMA).then_some(())?;
    Gate::new(gate.harnesses, gate.profile, gate.development_ports)
        .map(|checked| checked.with_credentials(gate.credentials))
        .map(|checked| checked.with_unattended(gate.unattended))
        .and_then(|checked| checked.with_protected_refs(gate.protected_refs))
        .and_then(|checked| checked.with_secret_destinations(gate.secret_destinations))
        .map(|checked| checked.with_package_verdicts(gate.package_verdicts))
}

/// The profile and development ports for `harness` under `guard_home`, or
/// `None` when the broker is off for it.
pub fn enabled(guard_home: &Path, harness: &str) -> Option<(Profile, Vec<u16>)> {
    read(guard_home)?.for_harness(harness)
}

/// Store `gate` under `guard_home`, readable and writable by the owner only.
/// The write goes to a new file beside the gate and is renamed over it, so a
/// reader sees the old gate or the new one, never a partial file. A gate
/// `read` would reject, malformed or too large, is refused and the stored gate
/// kept, since a stored gate `read` rejects would turn the broker off for
/// every harness.
pub fn write(guard_home: &Path, gate: &Gate) -> std::io::Result<()> {
    if checked(gate.clone()).as_ref() != Some(gate) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "the egress gate does not pass its own checks",
        ));
    }
    let mut text = serde_json::to_vec(gate).map_err(std::io::Error::other)?;
    text.push(b'\n');
    if text.len() as u64 > MAX_GATE_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "the egress gate is too large to store",
        ));
    }
    crate::custody::replace(&gate_path(guard_home), &text)
}

/// Remove the gate. Removing a gate that is not there succeeds.
pub fn clear(guard_home: &Path) -> std::io::Result<()> {
    match std::fs::remove_file(gate_path(guard_home)) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(error),
        _ => Ok(()),
    }
}

/// The file's bytes when it is a regular file of the current user that no
/// other user can write, within `cap` bytes, opened without following links.
pub(crate) fn read_private_bytes(path: &Path, cap: u64) -> Option<Vec<u8>> {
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
    let mut bytes = Vec::new();
    file.take(cap + 1).read_to_end(&mut bytes).ok()?;
    (bytes.len() as u64 <= cap).then_some(bytes)
}

fn read_private(path: &Path, cap: u64) -> Option<String> {
    String::from_utf8(read_private_bytes(path, cap)?).ok()
}

#[cfg(test)]
#[path = "gate_tests.rs"]
mod tests;
