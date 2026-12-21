//! Package verdicts at fetch time (GSB-T180, T181, T182).
//!
//! An install runs in the box, and its registry traffic passes the broker.
//! When the box fetches a package artifact (an npm tarball, a Python wheel
//! or source archive), the broker reads the whole artifact before handing
//! any of it on, names it by ecosystem, name and version, hashes it, and
//! decides:
//!
//! - A bad verdict for that name and version is blocked, whatever pins it,
//!   and so is a name and version a supply-chain advisory feed refuses.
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
use std::fmt;
use std::sync::{Arc, Mutex};

use base64::Engine;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};
use time::{Duration, OffsetDateTime};

pub use crate::registry_age::{Aged, Ages};
pub use crate::registry_python_version::python_version;

/// The minimum release age a clean verdict needs before an artifact passes
/// silently (ADR 0029).
pub const DEFAULT_MIN_RELEASE_AGE: Duration = Duration::hours(72);

/// The most holds one session records. Past it, a fetch is still held but
/// not recorded again.
const MAX_HOLDS: usize = 256;

/// The public registries that serve Guard's own distributions. Only a
/// download from one of these is known by name; a mirror or private index
/// could serve anything under the same file name.
const FIRST_PARTY_HOSTS: &[&str] = &["registry.npmjs.org", "files.pythonhosted.org"];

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

/// The artifact an npm registry path names: `[<prefix>]/<name>/-/<base>-<version>.tgz`,
/// where `<name>` may be `@scope/<base>` or `@scope%2f<base>`. A registry
/// may serve below a path prefix, so the name is read back from the last
/// `/-/`.
pub fn npm_artifact(path: &str) -> Option<Artifact> {
    let path = decoded_path(path)?;
    let (before, file) = path.rsplit_once("/-/")?;
    let mut segments = before.rsplit('/');
    let last = segments.next()?;
    let name = match segments.next() {
        Some(scope) if scope.starts_with('@') && !last.starts_with('@') => {
            format!("{scope}/{last}")
        }
        _ => last.to_owned(),
    };
    let base = name.rsplit('/').next()?;
    let version = file
        .strip_prefix(base)?
        .strip_prefix('-')?
        .strip_suffix(".tgz")?;
    let scoped = name.starts_with('@') && name.matches('/').count() == 1;
    let plain = !name.contains('/') && !name.starts_with('@');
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
/// or `.zip`, read from the last path segment wherever the index serves it.
pub fn python_artifact(path: &str) -> Option<Artifact> {
    let path = decoded_path(path)?;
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
        version: python_version(version)?,
    })
}

/// The path part of a request target, percent-decoded once. `None` when it
/// is not origin-form, does not decode to UTF-8, still holds a `%` (an
/// encoding of an encoding), carries a `;` parameter, or walks up with `..`.
fn decoded_path(target: &str) -> Option<String> {
    let path = target.split(['?', '#']).next()?;
    if !path.starts_with('/') {
        return None;
    }
    let bytes = path.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            let hex = std::str::from_utf8(bytes.get(index + 1..index + 3)?).ok()?;
            if !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                return None;
            }
            out.push(u8::from_str_radix(hex, 16).ok()?);
            index += 3;
        } else {
            out.push(bytes[index]);
            index += 1;
        }
    }
    let decoded = String::from_utf8(out).ok()?;
    // A `;` parameter can still reach an archive at a server that ignores
    // it, so such a path is never read as metadata.
    if decoded.contains(['%', ';']) || decoded.split('/').any(|segment| segment == "..") {
        return None;
    }
    Some(decoded)
}

/// Whether a request path that names no artifact must still be refused: it
/// looks like a package archive, with or without a trailing `/`, or it
/// cannot be read once decoded. Such a
/// path is never handed on as metadata.
pub fn archive_like(target: &str) -> bool {
    let Some(path) = decoded_path(target) else {
        return true;
    };
    // `<archive>/` reaches the archive at a server that ignores the slash.
    let file = path
        .trim_end_matches('/')
        .rsplit('/')
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    // The archive formats npm and pip install from.
    const SUFFIXES: &[&str] = &[
        ".tgz",
        ".whl",
        ".tar.gz",
        ".zip",
        ".egg",
        ".tar.bz2",
        ".tbz",
        ".tar",
        ".tar.xz",
        ".txz",
        ".tlz",
        ".tar.lz",
        ".tar.lzma",
    ];
    SUFFIXES.iter().any(|suffix| file.ends_with(suffix))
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
    /// The registry's own document dates the package itself younger than the
    /// minimum age, though the version may be older.
    YoungPackage,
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

/// A source of refusals by name and version, such as Guard's signed
/// supply-chain feed. It can only refuse: no answer passes a fetch, so a
/// feed that is missing, stale or wrong never lets more through.
pub trait Advisories: Send + Sync {
    /// Whether this name and version is refused.
    fn refuses(&self, artifact: &Artifact) -> bool;
}

/// A session's package knowledge: its lockfile pins, the verdict cache, the
/// advisory feed, the minimum release age, and the holds it has recorded.
#[derive(Debug, Default)]
pub struct Packages {
    pins: BTreeMap<Artifact, BTreeSet<String>>,
    verdicts: BTreeMap<Artifact, Verdict>,
    advisories: Feed,
    min_age: Duration,
    /// What the public registry's own package documents say about a release's
    /// age, for an artifact no verdict or pin covers (GSR-T052).
    ages: Ages,
    /// One hold per artifact, with the integrity first served for it.
    holds: Mutex<BTreeMap<Artifact, String>>,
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

    /// The advisory feed this session consults before anything can pass.
    pub fn advise(&mut self, advisories: Arc<dyn Advisories>) {
        self.advisories = Feed(Some(advisories));
    }

    pub fn pinned(&self) -> usize {
        self.pins.len()
    }

    /// The decision for one served artifact. `host` is the registry that
    /// served it.
    pub fn decide(
        &self,
        host: &str,
        artifact: &Artifact,
        integrity: &Integrity,
        now: OffsetDateTime,
    ) -> Decision {
        self.decide_bytes(host, artifact, Some(integrity), now)
    }

    /// The decision for an artifact before anything is fetched, for a route
    /// that cannot hand the broker the served bytes. A pin or a clean verdict
    /// for the name and version passes; a bad verdict, an advisory or no
    /// verdict decides as it would for any bytes.
    pub fn decide_unfetched(
        &self,
        host: &str,
        artifact: &Artifact,
        now: OffsetDateTime,
    ) -> Decision {
        self.decide_bytes(host, artifact, None, now)
    }

    fn decide_bytes(
        &self,
        host: &str,
        artifact: &Artifact,
        integrity: Option<&Integrity>,
        now: OffsetDateTime,
    ) -> Decision {
        let verdict = self.verdicts.get(artifact);
        if matches!(verdict, Some(Verdict::Bad { .. })) || self.advisories.refuses(artifact) {
            return Decision::Blocked(Blocked::Verdict);
        }
        if let Some(pins) = self.pins.get(artifact) {
            return if integrity
                .is_none_or(|integrity| pins.iter().any(|pinned| integrity.matches(pinned)))
            {
                Decision::Pass
            } else {
                Decision::Blocked(Blocked::PinMismatch)
            };
        }
        if FIRST_PARTY_HOSTS.contains(&host) && first_party(artifact) {
            return Decision::Pass;
        }
        match verdict {
            Some(Verdict::Clean {
                integrity: known,
                published,
                approved,
            }) => {
                if integrity.is_some_and(|integrity| !integrity.matches(known)) {
                    Decision::Held(HoldReason::Different)
                } else if *approved || published.is_some_and(|at| self.old_enough(at, now)) {
                    Decision::Pass
                } else {
                    Decision::Held(HoldReason::Young)
                }
            }
            _ => self.decide_aged(host, artifact, integrity, now),
        }
    }

    fn old_enough(&self, at: i64, now: OffsetDateTime) -> bool {
        OffsetDateTime::from_unix_timestamp(at)
            .ok()
            .and_then(|at| at.checked_add(self.min_age))
            .is_some_and(|old_enough| old_enough <= now)
    }

    /// An artifact no pin and no verdict covers, read against the age its
    /// public registry's own document gave it. The document can only tighten:
    /// a release it dates too recently is held as young, and bytes other than
    /// it lists are held as different. A release it dates as old enough is
    /// still held as unknown, because age alone is not a clean verdict, so
    /// nothing passes here that an empty cache would have held.
    fn decide_aged(
        &self,
        host: &str,
        artifact: &Artifact,
        integrity: Option<&Integrity>,
        now: OffsetDateTime,
    ) -> Decision {
        let Some(aged) = self.ages.get(host, artifact) else {
            return Decision::Held(HoldReason::Unknown);
        };
        if let (Some(served), Some(listed)) = (integrity, aged.integrity.as_deref()) {
            if !served.matches(listed) {
                return Decision::Held(HoldReason::Different);
            }
        }
        if !self.old_enough(aged.published, now) {
            Decision::Held(HoldReason::Young)
        } else if !self.old_enough(aged.created, now) {
            Decision::Held(HoldReason::YoungPackage)
        } else {
            Decision::Held(HoldReason::Unknown)
        }
    }

    /// Trust the package documents `host` serves, in addition to the public
    /// npm registry's.
    pub fn trust_metadata(&mut self, host: &str) {
        self.ages.trust(host);
    }

    /// Whether the registry's package document should be read for `artifact`.
    pub fn wants_age(&self, host: &str, artifact: &Artifact) -> bool {
        self.ages.wants(host, artifact)
    }

    /// Remember what the registry's package document said, or that it said
    /// nothing, so it is asked once per artifact.
    pub fn learn_age(&self, artifact: Artifact, aged: Option<Aged>) {
        self.ages.learn(artifact, aged);
    }

    /// When the version a clean verdict covers was published, in Unix
    /// seconds, if the cache knows.
    ///
    /// A registry's own date counts only from a host whose documents are
    /// trusted and only when the document lists the bytes served, so a mirror
    /// never shows a date cached from the public registry and a mismatched
    /// document supplies none.
    pub fn published(&self, host: &str, artifact: &Artifact, served: &Integrity) -> Option<i64> {
        match self.verdicts.get(artifact) {
            Some(Verdict::Clean { published, .. }) => *published,
            Some(Verdict::Bad { .. }) => None,
            None => {
                let aged = self.ages.get(host, artifact)?;
                served
                    .matches(aged.integrity.as_deref()?)
                    .then_some(aged.published)
            }
        }
    }

    /// Record a hold. `false` when this artifact was already held in the
    /// session, whatever bytes were served the second time, so the person
    /// is asked once per artifact. The fetch is refused either way.
    pub fn hold(&self, hold: &Hold) -> bool {
        let Ok(mut holds) = self.holds.lock() else {
            return false;
        };
        if holds.contains_key(&hold.artifact) || holds.len() >= MAX_HOLDS {
            return false;
        }
        holds.insert(hold.artifact.clone(), hold.integrity.clone());
        true
    }

    /// Reserve a review for these bytes: `true` when the artifact is already
    /// held with them, or the session had room and now holds them. Other
    /// bytes for a held artifact, or a full hold list, raise no new review,
    /// so a session cannot raise reviews without end. The check and the
    /// hold are one step, so two downloads at once cannot both take the
    /// last slot or both claim one artifact with different bytes.
    pub fn reserve_review(&self, artifact: &Artifact, integrity: &str) -> bool {
        let Ok(mut holds) = self.holds.lock() else {
            return false;
        };
        match holds.get(artifact) {
            Some(held) => held == integrity,
            None if holds.len() < MAX_HOLDS => {
                holds.insert(artifact.clone(), integrity.to_owned());
                true
            }
            None => false,
        }
    }

    /// The holds recorded so far, for the resident to raise as reviews.
    pub fn holds(&self) -> Vec<(Artifact, String)> {
        self.holds
            .lock()
            .map(|holds| {
                holds
                    .iter()
                    .map(|(artifact, integrity)| (artifact.clone(), integrity.clone()))
                    .collect()
            })
            .unwrap_or_default()
    }
}

#[derive(Default)]
struct Feed(Option<Arc<dyn Advisories>>);

impl Feed {
    fn refuses(&self, artifact: &Artifact) -> bool {
        self.0.as_ref().is_some_and(|feed| feed.refuses(artifact))
    }
}

impl fmt::Debug for Feed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(if self.0.is_some() {
            "Feed(on)"
        } else {
            "Feed(off)"
        })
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
