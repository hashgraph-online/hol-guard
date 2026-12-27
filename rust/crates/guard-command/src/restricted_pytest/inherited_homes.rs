//! Toolchain homes that Guard's own environment names outside HOME.
//!
//! The official Rust container images, most dev containers and many CI images
//! install rustup system-wide and point `RUSTUP_HOME` and `CARGO_HOME` at it
//! (`/usr/local/rustup`, `/usr/local/cargo`), leaving no `~/.rustup` or
//! `~/.cargo` behind. A contained Cargo build there found no toolchain: the
//! rustup proxy on PATH ran, but reported that no default toolchain is
//! configured, and the agent spent its turns working around a sandbox it could
//! not see into.
//!
//! These are read only when the HOME locations are missing, and only from this
//! process's environment, which the workspace does not control. A named home
//! is held to the rule the HOME caches meet: an absolute, existing directory
//! that no account but this user or root can change, down from `/`, outside
//! credential folders and agent state. It is granted read-only, like every
//! other toolchain root, and a rustup home must look like one.
use super::*;

/// The rustup installation `named` (an inherited `RUSTUP_HOME`) points at.
pub(super) fn rustup_home(home: &Path, named: Option<&OsStr>) -> Option<PathBuf> {
    let root = sealed_home(home, named?)?;
    root.join("toolchains").is_dir().then_some(root)
}

/// Cargo's registry and git caches below `named` (an inherited `CARGO_HOME`).
/// Each is granted on its own, so `credentials.toml` and the host config
/// beside them stay out of reach, as they do below `~/.cargo`.
pub(super) fn cargo_caches(home: &Path, named: Option<&OsStr>) -> Vec<(&'static str, PathBuf)> {
    let Some(root) = named.and_then(|named| sealed_home(home, named)) else {
        return Vec::new();
    };
    CARGO_CACHES
        .iter()
        .filter_map(|relative| {
            let name = relative.rsplit('/').next()?;
            let cache = root.join(name).canonicalize().ok()?;
            // A cache that resolves to the home itself (`registry -> .`) would
            // grant `credentials.toml` beside it.
            (cache != root && cache.starts_with(&root) && cache.is_dir() && sealed_ancestry(&cache))
                .then_some((name, cache))
        })
        .collect()
}

fn sealed_home(home: &Path, named: &OsStr) -> Option<PathBuf> {
    let path = Path::new(named);
    if !path.is_absolute() {
        return None;
    }
    let root = path.canonicalize().ok()?;
    let depth = root
        .components()
        .filter(|component| matches!(component, Component::Normal(_)))
        .count();
    let admitted = root.is_dir()
        && depth >= 2
        && !sensitive_for_exec(&root, home)
        && !AGENT_STATE
            .iter()
            .any(|state| root.starts_with(home.join(state)))
        && sealed_ancestry(&root);
    admitted.then_some(root)
}
