//! A held package artifact as a review (GSB-T182).
//!
//! A download the verdict path holds becomes a `package.install.held`
//! effect. The binding names the registry, the package, its version and the
//! exact bytes served, so an answer covers that artifact and nothing else:
//! Allow once releases the next identical fetch, and Always allow releases
//! it from then on. Other bytes under the same name and version are a new
//! review.
//!
//! The preview tells the person what they are approving: the package and
//! version, why it was held (no verdict yet, published too recently, or
//! other bytes than the reviewed ones) and whether installing it runs the
//! package's own code. The broker reads that from the artifact itself: an
//! npm tarball's `package.json` install hooks, and for Python, a source
//! archive builds by running its own setup code where a wheel does not.

use std::io::Read;

use flate2::read::MultiGzDecoder;
use guard_contracts::{
    compute_effect_digest, compute_effect_key, EffectBindingV1, EffectClassId, EffectPreviewV1,
    EffectReviewKindV1, EffectTier, Sha256Hex,
};

use crate::effect_release::{digest, HeldEffect};
use crate::registry_verdict::{Artifact, Ecosystem, HoldReason};

/// The class a held package download is reviewed under.
pub(crate) const CLASS: &str = "package.install.held";
/// The npm lifecycle scripts an install runs.
const INSTALL_SCRIPTS: &[&str] = &["preinstall", "install", "postinstall", "prepare"];
/// The most bytes inflated while looking for the manifest.
const MAX_INFLATED: u64 = 64 * 1024 * 1024;
/// The largest manifest read.
const MAX_MANIFEST: u64 = 1024 * 1024;
const BLOCK: usize = 512;
const HOUR: u64 = 60 * 60;
const DAY: u64 = 24 * HOUR;

/// Whether installing an artifact runs the package's own code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Scripts {
    /// Nothing in the artifact runs at install.
    None,
    /// An install hook, or a build from source, runs the package's code.
    Runs,
    /// The broker could not tell.
    Unread,
}

/// One artifact a registry served: the registry host, the artifact its
/// path names, the integrity of its bytes, the request target and the body.
pub(crate) struct Served<'a> {
    pub registry: &'a str,
    pub artifact: &'a Artifact,
    pub integrity: &'a str,
    pub target: &'a str,
    pub body: &'a [u8],
}

/// The review for a held artifact.
pub(crate) fn held(
    session: &str,
    served: &Served<'_>,
    reason: HoldReason,
    age: Option<u64>,
) -> Option<HeldEffect> {
    let Served {
        registry,
        artifact,
        integrity,
        target,
        body,
    } = *served;
    Some(HeldEffect {
        session: session.to_owned(),
        kind: EffectReviewKindV1::Held,
        tier: EffectTier::HeldCrossing,
        binding: binding(registry, artifact, integrity)?,
        preview: preview(
            registry,
            artifact,
            reason,
            age,
            scripts(artifact, target, body),
        ),
    })
}

/// The binding: the class, keyed by registry, ecosystem, name, version and
/// the served bytes' integrity, with the integrity as the payload.
/// The target a session policy rule names to scope itself to one
/// artifact: registry, ecosystem, name, version and the bytes' integrity.
/// The binding is keyed by the same digest.
pub(crate) fn target_digest(
    registry: &str,
    artifact: &Artifact,
    integrity: &str,
) -> Option<Sha256Hex> {
    digest(&[
        registry.as_bytes(),
        ecosystem(artifact.ecosystem).as_bytes(),
        artifact.name.as_bytes(),
        artifact.version.as_bytes(),
        integrity.as_bytes(),
    ])
}

pub(crate) fn binding(
    registry: &str,
    artifact: &Artifact,
    integrity: &str,
) -> Option<EffectBindingV1> {
    let class = EffectClassId::try_from(CLASS.to_owned()).ok()?;
    let target = target_digest(registry, artifact, integrity)?;
    let key = compute_effect_key(&class, &target, None, &[]).ok()?;
    let payload = digest(&[integrity.as_bytes()])?;
    let digest = compute_effect_digest(&key, &payload).ok()?;
    Some(EffectBindingV1 { class, key, digest })
}

pub(crate) fn preview(
    registry: &str,
    artifact: &Artifact,
    reason: HoldReason,
    age: Option<u64>,
    scripts: Scripts,
) -> EffectPreviewV1 {
    let reason = match reason {
        HoldReason::Unknown => "Held: Guard has no verdict for this version yet",
        HoldReason::Young => "Held: this version was published less than 72 hours ago",
        HoldReason::Different => "Held: the registry served other bytes than the reviewed ones",
    };
    let scripts = match (scripts, artifact.ecosystem) {
        (Scripts::None, _) => "Runs no package code at install",
        (Scripts::Runs, Ecosystem::Npm) => "Runs its own install scripts",
        (Scripts::Runs, Ecosystem::PyPi) => "Builds from source, which runs its own setup code",
        (Scripts::Unread, _) => "Guard could not read whether it runs code at install",
    };
    let package = format!(
        "{} {} {}",
        ecosystem(artifact.ecosystem),
        artifact.name,
        artifact.version
    );
    let age = match age {
        Some(seconds) if seconds < 2 * DAY => format!("Published {} hours ago", seconds / HOUR),
        Some(seconds) => format!("Published {} days ago", seconds / DAY),
        None => "Publish date unknown".to_owned(),
    };
    EffectPreviewV1::bounded(
        registry,
        "install",
        &[package, reason.to_owned(), age, scripts.to_owned()],
    )
}

/// Whether installing the artifact at `target` runs the package's code.
pub(crate) fn scripts(artifact: &Artifact, target: &str, body: &[u8]) -> Scripts {
    match artifact.ecosystem {
        Ecosystem::PyPi => {
            let path = target.split(['?', '#']).next().unwrap_or("");
            if path.ends_with(".whl") {
                Scripts::None
            } else {
                Scripts::Runs
            }
        }
        Ecosystem::Npm => npm_scripts(body),
    }
}

fn ecosystem(ecosystem: Ecosystem) -> &'static str {
    match ecosystem {
        Ecosystem::Npm => "npm",
        Ecosystem::PyPi => "pypi",
    }
}

/// Read the npm tarball's top-level `package.json` and look for an install
/// hook. A root `binding.gyp` makes npm build native code at install, so it
/// runs. A tarball the broker cannot walk whole, one carrying the manifest
/// twice (extraction keeps the later copy), or one whose manifest it cannot
/// read is [`Scripts::Unread`]. Every gzip member is read, so an entry in a
/// later member counts, and a stream that does not end within the inflate
/// limit is unread.
fn npm_scripts(body: &[u8]) -> Scripts {
    let mut inflated = MultiGzDecoder::new(body).take(MAX_INFLATED);
    let walked = tar_manifest(&mut inflated);
    let Some(walked) = walked.filter(|_| inflated.limit() > 0) else {
        return Scripts::Unread;
    };
    if walked.native_build {
        return Scripts::Runs;
    }
    let Some(manifest) = walked.manifest else {
        return Scripts::Unread;
    };
    let Ok(manifest) = serde_json::from_slice::<serde_json::Value>(&manifest) else {
        return Scripts::Unread;
    };
    let Some(scripts) = manifest.get("scripts") else {
        return Scripts::None;
    };
    let Some(scripts) = scripts.as_object() else {
        return Scripts::Unread;
    };
    if INSTALL_SCRIPTS
        .iter()
        .any(|name| scripts.contains_key(*name))
    {
        Scripts::Runs
    } else {
        Scripts::None
    }
}

/// What a whole walk of an npm tarball found.
struct Walked {
    manifest: Option<Vec<u8>>,
    native_build: bool,
}

/// Walk a tar stream to its end and keep the one `<top>/package.json`
/// regular file and whether a root `binding.gyp` is present. Extended
/// headers can rename an entry, and a second manifest would replace the
/// first on extraction, so a stream with either is not read. An extractor
/// may read past the end-of-archive block, so anything but zero padding
/// after it is not read either.
fn tar_manifest(mut tar: impl Read) -> Option<Walked> {
    let mut header = [0u8; BLOCK];
    let mut walked = Walked {
        manifest: None,
        native_build: false,
    };
    loop {
        tar.read_exact(&mut header).ok()?;
        if header.iter().all(|byte| *byte == 0) {
            return only_zeros(tar).then_some(walked);
        }
        let size = octal(&header[124..136])?;
        match header[156] {
            b'0' | 0 => {}
            b'5' => {}
            _ => return None,
        }
        let name = text(&header[..100])?;
        let prefix = text(&header[345..500])?;
        let path = if prefix.is_empty() {
            name.to_owned()
        } else {
            format!("{prefix}/{name}")
        };
        let padded = size.div_ceil(BLOCK as u64) * BLOCK as u64;
        let file = header[156] != b'5';
        if file && is_root(&path, "binding.gyp") {
            walked.native_build = true;
        }
        if file && is_root(&path, "package.json") {
            if size > MAX_MANIFEST || walked.manifest.is_some() {
                return None;
            }
            let mut manifest = vec![0u8; usize::try_from(size).ok()?];
            tar.read_exact(&mut manifest).ok()?;
            let rest = padded - size;
            std::io::copy(&mut (&mut tar).take(rest), &mut std::io::sink()).ok()?;
            walked.manifest = Some(manifest);
            continue;
        }
        std::io::copy(&mut (&mut tar).take(padded), &mut std::io::sink()).ok()?;
    }
}

/// Whether the rest of the stream is zero padding.
fn only_zeros(mut tar: impl Read) -> bool {
    let mut chunk = [0u8; BLOCK];
    loop {
        match tar.read(&mut chunk) {
            Ok(0) => return true,
            Ok(read) if chunk[..read].iter().all(|byte| *byte == 0) => {}
            Ok(_) | Err(_) => return false,
        }
    }
}

/// Whether `path` names `file` at the package root. npm drops the first
/// component as it stands, whatever it is, then empty and `.` components,
/// so `package/./package.json` and `./package.json` are both the root
/// manifest.
fn is_root(path: &str, file: &str) -> bool {
    let Some((_, rest)) = path.split_once('/') else {
        return false;
    };
    let mut parts = rest
        .split('/')
        .filter(|part| !part.is_empty() && *part != ".");
    matches!((parts.next(), parts.next()), (Some(name), None) if name == file)
}

fn text(field: &[u8]) -> Option<&str> {
    let end = field
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(field.len());
    std::str::from_utf8(&field[..end]).ok()
}

fn octal(field: &[u8]) -> Option<u64> {
    let digits = text(field)?.trim_matches([' ', '\0']);
    if digits.is_empty() {
        return Some(0);
    }
    u64::from_str_radix(digits, 8).ok()
}

#[cfg(test)]
#[path = "package_effect_tests.rs"]
mod tests;
