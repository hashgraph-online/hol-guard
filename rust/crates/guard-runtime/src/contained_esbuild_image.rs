//! One private native esbuild image for a contained Vitest run's transforms.
//!
//! Vitest transforms TypeScript with the project's own esbuild binary. The
//! sandbox runs a private copy instead, read here once from the project's
//! `node_modules` into a directory of its own, so a child cannot replace
//! the image by renaming a writable scratch ancestor.

use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use nix::fcntl::OFlag;

use super::{Failure, Outcome};

/// The largest esbuild image copied.
const LIMIT: u64 = 64 * 1024 * 1024;
/// The largest esbuild manifest read.
const MANIFEST_LIMIT: u64 = 64 * 1024;
/// The first bytes of an ELF or Mach-O executable.
const MAGIC: [[u8; 4]; 5] = [
    *b"\x7fELF",
    *b"\xcf\xfa\xed\xfe",
    *b"\xce\xfa\xed\xfe",
    *b"\xfe\xed\xfa\xcf",
    *b"\xca\xfe\xba\xbe",
];
const UNAVAILABLE: &str = "vitest_restricted_esbuild_unavailable";

/// The image a run uses: the project's binary, the private copy, and the
/// version the project's manifest names.
pub(super) struct Image {
    pub(super) source: PathBuf,
    pub(super) image: PathBuf,
    pub(super) version: String,
}

/// The private copy of `project`'s esbuild in `images`, or `None` when the
/// project installs no esbuild.
///
/// `follow` is the package chain that loads esbuild. A Vitest run follows
/// Vitest and then Vite. A tsx run follows tsx and stops there, so Vite's
/// nested binary is not selected for a runner that cannot load it.
pub(super) fn snapshot(project: &Path, images: &Path, follow: &[&str]) -> Outcome<Option<Image>> {
    let modules = esbuild_modules(project, follow);
    let manifest = modules.join("esbuild/package.json");
    if !manifest.exists() {
        return Ok(None);
    }
    copy(project, &manifest, images).map(Some).ok_or_else(|| {
        Failure::new(
            UNAVAILABLE,
            "The local transform image could not be safely prepared.",
        )
    })
}

/// The `node_modules` directory whose esbuild `follow` loads.
///
/// Vitest reaches esbuild through Vite, and Node resolves each from the
/// package that requires it: when Vite's esbuild differs from the
/// project's, Vite carries its own copy and loads that one. A tsx run
/// follows tsx instead, because tsx cannot load Vite's binary. The image
/// must be the binary that the runner loads, since esbuild refuses a binary of
/// another version. Each step resolves as Node does, from the requiring
/// package's real directory up to the project, and a step that finds
/// nothing resolves the next name from where the walk stands, so a project
/// without those packages falls back to its own `node_modules`.
///
/// A linked worktree may link its whole `node_modules` to the checkout that
/// installed it. The real directory of such a package lies in that checkout,
/// so the walk goes on there, up to the directory that holds the packages.
/// If that resolution selects an esbuild outside the borrowed package root,
/// `copy` refuses it. Do not silently substitute the root binary, even if
/// its version appears to match: it is not the image the runner resolved.
fn esbuild_modules(project: &Path, follow: &[&str]) -> PathBuf {
    let fallback = project.join("node_modules");
    let Ok(mut top) = project.canonicalize() else {
        return fallback;
    };
    let borrowed = fallback
        .canonicalize()
        .ok()
        .filter(|modules| !modules.starts_with(&top));
    let mut from = top.clone();
    for name in follow {
        if let Some(package) =
            resolve(&from, name, &top).and_then(|modules| modules.join(name).canonicalize().ok())
        {
            if let Some(modules) = borrowed.as_ref().filter(|root| package.starts_with(root)) {
                top = modules.parent().unwrap_or(modules).to_path_buf();
            }
            if package.starts_with(&top) {
                from = package;
            }
        }
    }
    resolve(&from, "esbuild", &top).unwrap_or(fallback)
}

/// The `node_modules` directory Node would find `name` in, searching from
/// `from` up to `top` and never above it.
fn resolve(from: &Path, name: &str, top: &Path) -> Option<PathBuf> {
    for directory in from.ancestors() {
        if !directory.starts_with(top) {
            return None;
        }
        if directory
            .file_name()
            .is_some_and(|base| base != "node_modules")
            || directory == top
        {
            let modules = directory.join("node_modules");
            if modules.join(name).join("package.json").is_file() {
                return Some(modules);
            }
        }
    }
    None
}

fn copy(project: &Path, manifest: &Path, images: &Path) -> Option<Image> {
    let root = project.join("node_modules").canonicalize().ok()?;
    let resolved = manifest.canonicalize().ok()?;
    if !resolved.starts_with(&root) {
        return None;
    }
    let raw = read_regular(&resolved, MANIFEST_LIMIT)?.1;
    let package: serde_json::Value = serde_json::from_slice(&raw).ok()?;
    let version = package.get("version")?.as_str()?;
    if package.get("name").and_then(serde_json::Value::as_str) != Some("esbuild")
        || !release_version(version)
    {
        return None;
    }
    // pnpm links Vite to esbuild in another store directory. The platform
    // package sits beside that real esbuild, not beside Vite.
    let source = platform_binary(&resolved, &root)?;
    let (metadata, image) = read_regular(&source, LIMIT)?;
    let uid = nix::unistd::getuid().as_raw();
    // Another local account can replace a group- or world-writable image
    // before this copy. The private 0500 file is only as trustworthy as the
    // bytes read here, so those write bits stay a refusal unless a private
    // ancestor keeps every other account from reaching the file.
    if ![0, uid].contains(&metadata.uid())
        || (metadata.mode() & 0o022 != 0 && !private_ancestor(&source, uid))
        || metadata.mode() & 0o100 == 0
        || !(4..=LIMIT).contains(&metadata.size())
        || !MAGIC.iter().any(|magic| image.starts_with(magic))
    {
        return None;
    }
    let target = images.join("esbuild");
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o500)
        .custom_flags(OFlag::O_NOFOLLOW.bits())
        .open(&target)
        .ok()?;
    file.write_all(&image).ok()?;
    Some(Image {
        source,
        image: target,
        version: version.to_owned(),
    })
}

/// The platform esbuild binary beside the canonical package at `manifest`.
///
/// `manifest` is the real `package.json`, after links. pnpm keeps
/// `@esbuild` in that package's own `node_modules`, not beside the Vite
/// link that points at it. A binary outside `root` is refused, as is a
/// hoisted binary of some other install.
fn platform_binary(manifest: &Path, root: &Path) -> Option<PathBuf> {
    let modules = manifest.parent()?.parent()?;
    let source = modules
        .join("@esbuild")
        .join(format!("{}-{}", system()?, cpu()?))
        .join("bin/esbuild")
        .canonicalize()
        .ok()?;
    source.starts_with(root).then_some(source)
}

/// The bytes of the regular file at `path`, opened without following a
/// link or blocking on a pipe, and refused past `limit` bytes.
fn read_regular(path: &Path, limit: u64) -> Option<(std::fs::Metadata, Vec<u8>)> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags((OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK).bits())
        .open(path)
        .ok()?;
    let metadata = file.metadata().ok()?;
    if !metadata.is_file() {
        return None;
    }
    let mut raw = Vec::new();
    (&file).take(limit + 1).read_to_end(&mut raw).ok()?;
    (u64::try_from(raw.len()).ok()? <= limit).then_some((metadata, raw))
}

/// Whether a directory above `path` denies search to every other account.
///
/// Package managers such as Bun can unpack images with mode 0777. Under a
/// 0700 home directory those bits grant nothing: no other account can
/// traverse to the file, so it cannot replace it.
fn private_ancestor(path: &Path, uid: u32) -> bool {
    for directory in path.ancestors().skip(1) {
        let Ok(metadata) = std::fs::symlink_metadata(directory) else {
            return false;
        };
        if metadata.file_type().is_symlink() {
            return false;
        }
        if metadata.uid() == uid && metadata.mode() & 0o011 == 0 {
            return true;
        }
    }
    false
}

/// A release version as esbuild publishes it: three numbers of at most
/// eight digits.
fn release_version(version: &str) -> bool {
    let parts: Vec<&str> = version.split('.').collect();
    parts.len() == 3
        && parts
            .iter()
            .all(|part| (1..=8).contains(&part.len()) && part.bytes().all(|b| b.is_ascii_digit()))
}

fn system() -> Option<&'static str> {
    match std::env::consts::OS {
        "macos" => Some("darwin"),
        "linux" => Some("linux"),
        _ => None,
    }
}

fn cpu() -> Option<&'static str> {
    match std::env::consts::ARCH {
        "aarch64" => Some("arm64"),
        "x86_64" => Some("x64"),
        _ => None,
    }
}

#[cfg(test)]
#[path = "contained_esbuild_image_tests.rs"]
mod tests;
