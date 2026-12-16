//! Package verdicts at fetch time (GSB-T180, T181, T182).
//!
//! An install runs in the box, and its registry traffic passes the broker.
//! When the box fetches a package artifact (an npm tarball, a Python wheel
//! or source archive), the broker reads the whole artifact before handing
//! any of it on, names it by ecosystem, name and version, hashes it, and
//! decides:
//!
//! - A bad verdict for that name and version is blocked, whatever pins it.
//! - A lockfile entry that pins the same name, version and integrity is
//!   silent. A pin whose integrity differs from the bytes served is blocked:
//!   the registry served something other than what the project locked.
//! - Guard's own packages are silent.
//! - A clean verdict whose integrity matches and whose release is older
//!   than the minimum release age is silent. A person's approval counts as
//!   a clean verdict for that exact artifact.
//! - Anything else is held: unknown, too young, or a verdict for other
//!   bytes. A hold names the artifact once, however many installs ask.
//!
//! Lockfile pins are read on the host when the session starts, so a file
//! the box writes later changes nothing. The verdict cache is read the same
//! way, and refreshed by the resident between sessions.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;

use base64::Engine;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};
use time::{Duration, OffsetDateTime};

/// The minimum release age a clean verdict needs before an artifact passes
/// silently (ADR 0029).
pub const DEFAULT_MIN_RELEASE_AGE: Duration = Duration::hours(72);

/// The most holds one session records. Past it, a fetch is still held but
/// not recorded again.
const MAX_HOLDS: usize = 256;

/// Guard's own distributions, which the broker knows without a verdict.
const FIRST_PARTY: &[(Ecosystem, &str)] = &[
    (Ecosystem::PyPi, "hol-guard"),
    (Ecosystem::PyPi, "codex-plugin-scanner"),
    (Ecosystem::Npm, "@hol-org/guard"),
];

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Ecosystem {
    Npm,
    #[serde(rename = "pypi")]
    PyPi,
}

/// One package artifact, by the name and version its URL carries. Python
/// names are normalized the way the index compares them.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Artifact {
    pub ecosystem: Ecosystem,
    pub name: String,
    pub version: String,
}

/// The artifact an npm registry path names: `/<name>/-/<base>-<version>.tgz`,
/// where `<name>` may be `@scope/<base>` or `@scope%2f<base>`.
pub fn npm_artifact(path: &str) -> Option<Artifact> {
    let path = path.split(['?', '#']).next()?.strip_prefix('/')?;
    let (name, file) = path.split_once("/-/")?;
    let name = name.replace("%2f", "/").replace("%2F", "/");
    let base = name.rsplit('/').next()?;
    let version = file
        .strip_prefix(base)?
        .strip_prefix('-')?
        .strip_suffix(".tgz")?;
    let scoped = name.starts_with('@') && name.matches('/').count() == 1;
    let plain = !name.contains('/');
    let simple = |text: &str| {
        !text.is_empty()
            && text
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-._~@/+".contains(&byte))
    };
    if !(scoped || plain) || !simple(&name) || !simple(version) || version.contains('/') {
        return None;
    }
    Some(Artifact {
        ecosystem: Ecosystem::Npm,
        name: name.to_ascii_lowercase(),
        version: version.to_owned(),
    })
}

/// The artifact a Python file path names: a wheel
/// `<name>-<version>-<tags>.whl` or a source archive `<name>-<version>.tar.gz`
/// or `.zip`, anywhere below the host's `/packages/` path.
pub fn python_artifact(path: &str) -> Option<Artifact> {
    let path = path.split(['?', '#']).next()?;
    if !path.starts_with("/packages/") || path.contains("..") || path.contains('%') {
        return None;
    }
    let file = path.rsplit('/').next()?;
    let (name, version) = if let Some(stem) = file.strip_suffix(".whl") {
        let mut parts = stem.split('-');
        (parts.next()?, parts.next()?)
    } else {
        let stem = file
            .strip_suffix(".tar.gz")
            .or_else(|| file.strip_suffix(".zip"))?;
        stem.rsplit_once('-')?
    };
    let fine = |text: &str| {
        !text.is_empty()
            && text
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-_.+!".contains(&byte))
    };
    if !fine(name) || !fine(version) {
        return None;
    }
    Some(Artifact {
        ecosystem: Ecosystem::PyPi,
        name: python_name(name),
        version: version.to_owned(),
    })
}

/// A Python project name as the index compares it: lower case, with every
/// run of `-`, `_` and `.` one `-`.
pub fn python_name(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for character in name.chars() {
        if matches!(character, '-' | '_' | '.') {
            if !out.ends_with('-') {
                out.push('-');
            }
        } else {
            out.push(character.to_ascii_lowercase());
        }
    }
    out
}

/// The hashes of one artifact, in the forms lockfiles carry: npm's
/// `sha512-<base64>` and the `sha256-<base64>` a Python hash is read into.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Integrity {
    pub sha512: String,
    pub sha256: String,
}

impl Integrity {
    pub fn of(bytes: &[u8]) -> Self {
        let engine = base64::engine::general_purpose::STANDARD;
        Self {
            sha512: format!("sha512-{}", engine.encode(Sha512::digest(bytes))),
            sha256: format!("sha256-{}", engine.encode(Sha256::digest(bytes))),
        }
    }

    /// Whether `pinned` names these bytes. A pin in a form the broker does
    /// not compute matches nothing.
    pub fn matches(&self, pinned: &str) -> bool {
        pinned == self.sha512 || pinned == self.sha256
    }
}

/// A Python lockfile hash, `sha256:<hex>`, in the form [`Integrity`] uses.
pub fn python_hash(text: &str) -> Option<String> {
    let bytes = hex::decode(text.strip_prefix("sha256:")?).ok()?;
    (bytes.len() == 32).then(|| {
        format!(
            "sha256-{}",
            base64::engine::general_purpose::STANDARD.encode(bytes)
        )
    })
}

/// What the cache knows about one name and version.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", tag = "verdict")]
pub enum Verdict {
    /// Clean, or approved by the person, for the bytes `integrity` names.
    Clean {
        integrity: String,
        /// When the release was published, in Unix seconds.
        #[serde(default)]
        published: Option<i64>,
        /// The person approved this exact artifact: no release age applies.
        #[serde(default)]
        approved: bool,
    },
    /// Malicious or otherwise refused, whatever the bytes.
    Bad { reason: String },
}

/// Why a fetch is held.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum HoldReason {
    /// No verdict for this name and version.
    Unknown,
    /// A clean verdict, released less than the minimum age ago.
    Young,
    /// A verdict for other bytes than the registry served.
    Different,
}

/// What the broker does with one fetched artifact.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Decision {
    Pass,
    Held(HoldReason),
    Blocked(Blocked),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Blocked {
    /// The verdict is bad.
    Verdict,
    /// A lockfile pins this name and version to other bytes.
    PinMismatch,
}

/// One held fetch, as the person's review shows it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Hold {
    #[serde(flatten)]
    pub artifact: Artifact,
    pub integrity: String,
    pub reason: HoldReason,
}

/// A session's package knowledge: its lockfile pins, the verdict cache, the
/// minimum release age, and the holds it has recorded.
#[derive(Debug, Default)]
pub struct Packages {
    pins: BTreeMap<Artifact, BTreeSet<String>>,
    verdicts: BTreeMap<Artifact, Verdict>,
    min_age: Duration,
    holds: Mutex<BTreeSet<(Artifact, String)>>,
}

impl Packages {
    pub fn new(min_age: Duration) -> Self {
        Self {
            min_age,
            ..Self::default()
        }
    }

    /// A lockfile entry: this name and version are locked to `integrity`.
    pub fn pin(&mut self, artifact: Artifact, integrity: String) {
        self.pins.entry(artifact).or_default().insert(integrity);
    }

    pub fn verdict(&mut self, artifact: Artifact, verdict: Verdict) {
        self.verdicts.insert(artifact, verdict);
    }

    pub fn pinned(&self) -> usize {
        self.pins.len()
    }

    pub fn decide(
        &self,
        artifact: &Artifact,
        integrity: &Integrity,
        now: OffsetDateTime,
    ) -> Decision {
        let verdict = self.verdicts.get(artifact);
        if matches!(verdict, Some(Verdict::Bad { .. })) {
            return Decision::Blocked(Blocked::Verdict);
        }
        if let Some(pins) = self.pins.get(artifact) {
            return if pins.iter().any(|pinned| integrity.matches(pinned)) {
                Decision::Pass
            } else {
                Decision::Blocked(Blocked::PinMismatch)
            };
        }
        if first_party(artifact) {
            return Decision::Pass;
        }
        match verdict {
            Some(Verdict::Clean {
                integrity: known,
                published,
                approved,
            }) => {
                if !integrity.matches(known) {
                    Decision::Held(HoldReason::Different)
                } else if *approved
                    || published
                        .and_then(|at| OffsetDateTime::from_unix_timestamp(at).ok())
                        .is_some_and(|at| at + self.min_age <= now)
                {
                    Decision::Pass
                } else {
                    Decision::Held(HoldReason::Young)
                }
            }
            _ => Decision::Held(HoldReason::Unknown),
        }
    }

    /// Record a hold. `false` when this exact artifact was already held in
    /// the session, so the person is asked once per artifact.
    pub fn hold(&self, hold: &Hold) -> bool {
        let Ok(mut holds) = self.holds.lock() else {
            return false;
        };
        if holds.len() >= MAX_HOLDS {
            return false;
        }
        holds.insert((hold.artifact.clone(), hold.integrity.clone()))
    }

    /// The holds recorded so far, for the resident to raise as reviews.
    pub fn holds(&self) -> Vec<(Artifact, String)> {
        self.holds
            .lock()
            .map(|holds| holds.iter().cloned().collect())
            .unwrap_or_default()
    }
}

fn first_party(artifact: &Artifact) -> bool {
    FIRST_PARTY
        .iter()
        .any(|(ecosystem, name)| *ecosystem == artifact.ecosystem && *name == artifact.name)
}

#[cfg(test)]
#[path = "registry_verdict_tests.rs"]
mod tests;
