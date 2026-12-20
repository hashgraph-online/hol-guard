//! The hosted CI image's tool cache, read the way a system prefix is.
//!
//! Hosted Linux runners put `node` and `go` under
//! `/opt/hostedtoolcache/<tool>/<version>/<arch>/bin`, so the PATH entry the
//! session resolves them in is none of the trusted system prefixes, and the
//! box could neither run them nor find them on its own PATH. `python` is
//! already trusted there as a whole, and nothing else in the cache is.
//!
//! The reason for each class of path granted here:
//! - `node` and `go` are the two runtimes the cache installs that a contained
//!   test or build command starts by bare name, so without them an ordinary
//!   `node`, `npx` or `go test` call stopped at the launch check on a host
//!   that has them.
//! - Only the one install a PATH entry names is granted: the `<arch>`
//!   directory above its `bin`, which is where `npm` keeps its package tree
//!   and `go` keeps its standard library, and nothing beside it.
//! - Every directory from the tool's own down to the install must be owned by
//!   root or the caller and writable by no one else, so a directory another
//!   account can plant files in grants nothing.
//! - The image also links `go` from `/usr/bin` into that cache. The install
//!   such a link points into is granted only when it passes the same sealed
//!   check as any other install here, with no exemption of its own.
use super::*;
use std::path::Component;

/// The installs the `node` and `go` links in `bin` point into: the hosted
/// image links them into a system directory from the tool cache.
pub(super) fn linked_installs(
    bin: &Path,
    cache: &Path,
    sealed: impl Fn(&Path) -> bool,
) -> Vec<PathBuf> {
    HOSTED_TOOLS
        .iter()
        .filter_map(|tool| {
            let link = bin.join(tool);
            std::fs::symlink_metadata(&link)
                .ok()
                .filter(|metadata| metadata.file_type().is_symlink())?;
            let target = link.canonicalize().ok()?;
            install_root(target.parent()?, cache, &sealed)
        })
        .collect()
}

/// Where the hosted image installs its toolchains.
pub(super) const HOSTED_TOOL_CACHE: &str = "/opt/hostedtoolcache";

/// The cache's tools a contained command may start. Not `Python`, which the
/// trusted prefixes already cover, and not any other tool the image carries.
const HOSTED_TOOLS: &[&str] = &["node", "go"];

/// The install behind `canonical` when it is the `bin` of a `node` or `go`
/// install in `cache`, as `<cache>/<tool>/<version>/<arch>`.
pub(super) fn install_root(
    canonical: &Path,
    cache: &Path,
    sealed: impl Fn(&Path) -> bool,
) -> Option<PathBuf> {
    let relative = canonical.strip_prefix(cache).ok()?;
    let parts: Vec<&str> = relative
        .components()
        .map(|component| match component {
            Component::Normal(part) => part.to_str(),
            _ => None,
        })
        .collect::<Option<_>>()?;
    let [tool, version, arch, "bin"] = parts.as_slice() else {
        return None;
    };
    if !HOSTED_TOOLS.contains(tool) {
        return None;
    }
    let tool_directory = cache.join(tool);
    let version_directory = tool_directory.join(version);
    let install = version_directory.join(arch);
    let sealed_all = sealed(&tool_directory) && sealed(&version_directory) && sealed(&install);
    sealed_all.then_some(install)
}

#[cfg(test)]
#[path = "hosted_tools_tests.rs"]
mod tests;
