//! The caller's own tool directories a workspace sandbox may execute from.
//!
//! A `bin` or `shims` directory on the caller's PATH, such as `~/.local/bin`,
//! a language SDK's, or a version manager's (`~/.pyenv/shims`), or a package
//! manager's home that holds its shims directly (`PNPM_HOME`), names tools a
//! run expects to find. It is granted, read-only, only when it lies outside
//! the workspace, credential folders and agent state, and when no account but
//! this user or root can change it or any directory above it, so nothing it
//! names can be swapped by anyone else. The ownership rule is
//! `pretool::path_trust::private_directory`.
use super::*;
use std::os::unix::fs::MetadataExt;
use std::path::Component;

#[path = "inherited_homes.rs"]
mod inherited_homes;

/// Package-manager homes that hold their shims directly instead of in `bin`,
/// relative to HOME. They are granted even below `Library`.
const TOOL_HOMES: &[&str] = &["Library/pnpm", ".local/share/pnpm"];
/// Directory names a PATH entry uses for the tools it offers. A version
/// manager (pyenv, rye, asdf, rbenv) puts its `shims` directory on PATH, not
/// the `bin` directory the shims dispatch to; both name tools the same way.
const TOOL_DIRECTORY_NAMES: &[&str] = &["bin", "shims"];
/// Agent and Guard state below HOME. Guard's package shims live there and
/// must never answer for a tool inside the sandbox.
const AGENT_STATE: &[&str] = &[".claude", ".codex", ".hol-guard", ".omp"];
/// The directory a package manager installs a dependency tree into. A
/// harness puts a tool from that tree on the agent shell's PATH under a name
/// of its own: `node_modules/.bin`, or a vendored directory inside a platform
/// package, such as the one the Codex CLI prepends so `rg` is always found.
/// None of them is named `bin` or `shims`, so [`TOOL_DIRECTORY_NAMES`] misses
/// them and a program the session resolved there has no sandbox to run in.
const PACKAGE_TREE: &str = "node_modules";
/// Corepack's default cache, relative to HOME.
const COREPACK_CACHE: &str = ".cache/node/corepack";
/// Go's module cache, below GOPATH's default. It holds the dependency sources
/// a build compiles, written read-only by `go` itself.
const GO_MODULE_CACHE: &str = "go/pkg/mod";
/// Cargo's caches of fetched crate sources, relative to HOME. The run gets
/// its own `CARGO_HOME`, where cargo takes its locks, with these linked into
/// it.
const CARGO_CACHES: &[&str] = &[".cargo/registry", ".cargo/git"];
/// A rustup installation, relative to HOME.
const RUSTUP_HOME: &str = ".rustup";
/// Maven's local repository, relative to HOME. It holds the artifacts a build
/// resolves; the run gets its own local repository with this one linked in.
const MAVEN_REPOSITORY: &str = ".m2/repository";
/// Maven's wrapper distributions, relative to HOME. A project's `mvnw` runs
/// the Maven version the project pins, unpacked here by whoever first ran the
/// wrapper; the run gets its own Maven user home with these linked in.
const MAVEN_WRAPPER_DISTS: &str = ".m2/wrapper/dists";

/// `canonical`, the resolved PATH entry, when it is a sealed tool directory
/// of the caller's that a workspace run may read and execute from.
pub(super) fn tool_root(canonical: &Path, homes: &[PathBuf], workspace: &Path) -> Option<PathBuf> {
    let workspace = workspace
        .canonicalize()
        .unwrap_or_else(|_| workspace.to_path_buf());
    let tool_home = homes.iter().any(|home| {
        TOOL_HOMES
            .iter()
            .any(|tool| home.join(tool).as_path() == canonical)
    });
    let named = canonical
        .file_name()
        .and_then(OsStr::to_str)
        .is_some_and(|name| TOOL_DIRECTORY_NAMES.contains(&name));
    let depth = canonical
        .components()
        .filter(|component| matches!(component, Component::Normal(_)))
        .count();
    let admitted = (named || tool_home)
        && canonical.is_absolute()
        && depth >= 2
        && !homes.is_empty()
        && !canonical.starts_with(&workspace)
        && !workspace.starts_with(canonical)
        && homes.iter().all(|home| {
            !AGENT_STATE
                .iter()
                .any(|state| canonical.starts_with(home.join(state)))
                && (tool_home || !sensitive_for_exec(canonical, home))
        })
        && sealed_ancestry(canonical);
    admitted.then(|| canonical.to_path_buf())
}

/// The installed dependency tree `canonical` is a tool directory of: the
/// outermost [`PACKAGE_TREE`] directory above it, when a workspace run may
/// read and execute from that tree. The tree rather than the PATH entry
/// alone, because the entries of a `.bin` directory are links into the
/// packages beside it, and a grant of the directory holding the links would
/// not reach the programs they name. It is held to what [`tool_root`] asks of
/// a tool directory: outside the workspace, credential folders and agent
/// state, and sealed from `/` down. Sealing the PATH entry alone would not
/// cover the directories its entries resolve into, which are the programs the
/// run would actually execute, so [`sealed_link_targets`] holds those to the
/// same rule. Read-only, like every other granted root.
pub(super) fn package_tree_root(
    canonical: &Path,
    homes: &[PathBuf],
    workspace: &Path,
) -> Option<PathBuf> {
    let workspace = workspace
        .canonicalize()
        .unwrap_or_else(|_| workspace.to_path_buf());
    let root = canonical
        .ancestors()
        .skip(1)
        .filter(|ancestor| ancestor.file_name() == Some(OsStr::new(PACKAGE_TREE)))
        .last()?;
    let admitted = root.is_absolute()
        && !homes.is_empty()
        && !root.starts_with(&workspace)
        && !workspace.starts_with(root)
        && homes.iter().all(|home| {
            !AGENT_STATE
                .iter()
                .any(|state| root.starts_with(home.join(state)))
                && !sensitive_for_exec(root, home)
        })
        && sealed_ancestry(canonical)
        && sealed_link_targets(canonical, root);
    admitted.then(|| root.to_path_buf())
}

/// Entries a tool directory inside a package tree may hold before the grant
/// is refused instead of checked in part.
const MAX_TREE_LINKS: usize = 1024;

/// Every entry of `entries`, the PATH directory, that resolves into `root`
/// lands in a directory no other account can write. The entries of a `.bin`
/// directory are links into the packages beside it, so those package
/// directories, not the directory holding the links, are what the run
/// executes from; granting the tree without checking them would let any
/// account that can write one of them choose the program. A target outside
/// `root` is not reached through this grant and is left to the rules that
/// cover wherever it does live. A directory holding more than
/// [`MAX_TREE_LINKS`] entries is refused rather than checked in part.
fn sealed_link_targets(entries: &Path, root: &Path) -> bool {
    let Ok(listing) = std::fs::read_dir(entries) else {
        return false;
    };
    let mut sealed: Vec<PathBuf> = Vec::new();
    for (seen, entry) in listing.flatten().enumerate() {
        if seen >= MAX_TREE_LINKS {
            return false;
        }
        let Some(directory) = entry
            .path()
            .canonicalize()
            .ok()
            .and_then(|target| target.parent().map(Path::to_path_buf))
        else {
            continue;
        };
        if !directory.starts_with(root) || sealed.contains(&directory) {
            continue;
        }
        if !sealed_below(root, &directory) {
            return false;
        }
        sealed.push(directory);
    }
    true
}

/// Every directory from `root` down to `directory` is this user's or root's
/// and no other account can write it. The caller has already sealed `root`
/// and everything above it, so only what lies below it is walked again.
fn sealed_below(root: &Path, directory: &Path) -> bool {
    let uid = nix::unistd::geteuid().as_raw();
    directory
        .ancestors()
        .take_while(|ancestor| *ancestor != root)
        .all(|ancestor| private_directory(ancestor, uid))
}

/// Whether `root` is an installed dependency tree, granted whole by
/// [`package_tree_root`] rather than named as narrowly as the other tool
/// directories are. Such a grant carries whatever else the tree holds, so the
/// Linux sandbox hides the credential files inside it as it does the
/// workspace's.
pub(in crate::restricted_pytest) fn is_package_tree(root: &Path) -> bool {
    root.file_name() == Some(OsStr::new(PACKAGE_TREE))
}

/// Shared directories below HOME that many unrelated tools write into. A
/// `shims` directory inside one of them names its own tools, but its
/// neighbours are not that manager's machinery, so none of them is granted.
const SHARED_HOME_ROOTS: &[&str] = &[".cache", ".local", ".var"];

/// The version manager's own root, as the parent of an accepted `shims`
/// directory, when granting that root's contents grants only this manager.
/// It has to be a directory of the manager's own directly below a home
/// (`~/.pyenv`, `~/.rye`), never a home itself, agent state, a credential
/// folder, or a shared area such as `~/.local` that other tools also fill.
fn manager_root<'a>(shims: &'a Path, homes: &[PathBuf]) -> Option<&'a Path> {
    let root = shims.parent()?;
    let home = homes
        .iter()
        .find(|home| root.parent() == Some(home.as_path()))?;
    let name = root.file_name().and_then(OsStr::to_str)?;
    let shared = SHARED_HOME_ROOTS.contains(&name) || AGENT_STATE.contains(&name);
    (!shared && !sensitive_for_exec(root, home)).then_some(root)
}

/// The sealed sibling directories of an accepted `shims` directory, which
/// hold the machinery its shims dispatch to. A pyenv shim runs
/// `~/.pyenv/libexec/pyenv`, which runs an interpreter in
/// `~/.pyenv/versions`; rye's shims run its own tree. Granting the shims
/// directory alone contains the command and then fails it. Directories only,
/// so a credential file beside them (`~/.rye/credentials`) is never read, and
/// each must clear what [`tool_root`] asks of the shims directory itself.
pub(super) fn shim_siblings(shims: &Path, homes: &[PathBuf], workspace: &Path) -> Vec<PathBuf> {
    if shims.file_name().and_then(OsStr::to_str) != Some("shims") {
        return Vec::new();
    }
    let Some(root) = manager_root(shims, homes) else {
        return Vec::new();
    };
    let Ok(entries) = std::fs::read_dir(root) else {
        return Vec::new();
    };
    let workspace = workspace
        .canonicalize()
        .unwrap_or_else(|_| workspace.to_path_buf());
    let mut siblings: Vec<PathBuf> = Vec::new();
    for entry in entries.flatten().take(64) {
        let path = entry.path();
        if path == shims || !path.is_dir() {
            continue;
        }
        let Ok(canonical) = path.canonicalize() else {
            continue;
        };
        if canonical.starts_with(shims)
            || canonical.starts_with(&workspace)
            || workspace.starts_with(&canonical)
            || !sealed_ancestry(&canonical)
            || homes.iter().any(|home| {
                AGENT_STATE
                    .iter()
                    .any(|state| canonical.starts_with(home.join(state)))
                    || sensitive_for_exec(&canonical, home)
            })
        {
            continue;
        }
        if !siblings.contains(&canonical) {
            siblings.push(canonical);
        }
        if siblings.len() == 16 {
            break;
        }
    }
    siblings
}

/// `relative` below `home`, when it is sealed like a tool directory. A
/// toolchain cache holds what a build reads and the sandbox has no network to
/// fetch again, so it is granted read-only rather than replaced by an empty
/// private one; what the build writes goes to a private directory instead.
fn sealed_cache(home: &Path, relative: &str) -> Option<PathBuf> {
    let cache = home.join(relative).canonicalize().ok()?;
    (cache.starts_with(home) && cache.is_dir() && sealed_ancestry(&cache)).then_some(cache)
}

/// Corepack's cache, from which a shim (`pnpm`, `yarn`) runs the
/// package-manager version it stores.
pub(super) fn corepack_home(home: &Path) -> Option<PathBuf> {
    sealed_cache(home, COREPACK_CACHE)
}

/// Go's module cache, holding the dependency sources a build compiles. `go`
/// never writes it during a build.
pub(super) fn go_module_cache(home: &Path) -> Option<PathBuf> {
    sealed_cache(home, GO_MODULE_CACHE)
}

/// Cargo's registry and git checkouts, holding the crate sources a build
/// compiles. They sit beside `credentials.toml`, which stays out of reach
/// because each directory is granted on its own.
pub(super) fn cargo_caches(home: &Path) -> Vec<(&'static str, PathBuf)> {
    CARGO_CACHES
        .iter()
        .filter_map(|relative| {
            let name = relative.rsplit('/').next()?;
            let cache = sealed_cache(home, relative)?;
            // A cache that resolves to `~/.cargo` itself (`registry -> .`)
            // would grant `credentials.toml` beside it.
            let cargo = home.join(".cargo").canonicalize().ok()?;
            (cache != cargo).then_some((name, cache))
        })
        .collect()
}

/// The rustup installation, from which `cargo` and `rustc` resolve the
/// toolchain a build runs. An empty `~/.rustup` (left by a rustup run on a
/// host whose real installation lives at an inherited `RUSTUP_HOME`) holds no
/// toolchain, and naming it would hide the installation the build needs.
pub(super) fn rustup_home(home: &Path) -> Option<PathBuf> {
    sealed_cache(home, RUSTUP_HOME).filter(|root| root.join("toolchains").is_dir())
}

/// Maven's local repository, holding the artifacts a build resolves. It sits
/// below `~/.m2`, which also holds `settings.xml` and its server credentials;
/// granting the repository on its own keeps those out of the run.
pub(super) fn maven_repository(home: &Path) -> Option<PathBuf> {
    sealed_cache(home, MAVEN_REPOSITORY)
}

/// [`maven_repository`] for this account's HOME from the password database.
pub(in crate::restricted_pytest) fn host_maven_repository() -> Option<PathBuf> {
    maven_repository(&host_home_directory()?)
}

/// Maven's wrapper distributions, holding the Maven a project's `mvnw` runs.
/// They sit below `~/.m2` beside `settings.xml`, so they are granted on their
/// own, as the local repository is. Without them a contained wrapper run would
/// try to download its distribution and fail, because there is no network.
pub(super) fn maven_wrapper_dists(home: &Path) -> Option<PathBuf> {
    sealed_cache(home, MAVEN_WRAPPER_DISTS)
}

/// [`maven_wrapper_dists`] for this account's HOME from the password database.
pub(in crate::restricted_pytest) fn host_maven_wrapper_dists() -> Option<PathBuf> {
    maven_wrapper_dists(&host_home_directory()?)
}

/// [`go_module_cache`] for this account's HOME from the password database.
pub(in crate::restricted_pytest) fn host_go_module_cache() -> Option<PathBuf> {
    go_module_cache(&host_home_directory()?)
}

/// [`cargo_caches`] for this account's HOME from the password database.
///
/// A host with no `~/.cargo` caches falls back to the `CARGO_HOME` this
/// process inherited; see [`inherited_homes`].
pub(in crate::restricted_pytest) fn host_cargo_caches() -> Vec<(&'static str, PathBuf)> {
    host_home_directory()
        .map(|home| {
            let found = cargo_caches(&home);
            if found.is_empty() {
                inherited_homes::cargo_caches(&home, std::env::var_os("CARGO_HOME").as_deref())
            } else {
                found
            }
        })
        .unwrap_or_default()
}

/// [`rustup_home`] for this account's HOME from the password database.
///
/// A host with no toolchain in `~/.rustup` falls back to the `RUSTUP_HOME` it
/// inherited; see [`inherited_homes`].
pub(in crate::restricted_pytest) fn host_rustup_home() -> Option<PathBuf> {
    let home = host_home_directory()?;
    rustup_home(&home)
        .or_else(|| inherited_homes::rustup_home(&home, std::env::var_os("RUSTUP_HOME").as_deref()))
}

/// [`corepack_home`] for this account's HOME from the password database.
pub(in crate::restricted_pytest) fn host_corepack_home() -> Option<PathBuf> {
    corepack_home(&host_home_directory()?)
}

/// Every directory from `/` down to `path` is this user's or root's and no
/// other account can write it, sticky or not.
fn sealed_ancestry(path: &Path) -> bool {
    let uid = nix::unistd::geteuid().as_raw();
    path.ancestors()
        .all(|directory| private_directory(directory, uid))
}

/// `path_trust::private_directory`: a directory, read without following a
/// link, that belongs to `uid` or root and that no other user can write.
fn private_directory(path: &Path, uid: u32) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|metadata| {
        metadata.is_dir()
            && (metadata.uid() == uid || metadata.uid() == 0)
            && metadata.mode() & 0o022 == 0
    })
}

/// The version-manager releases a command starts by their own path.
///
/// A session's PATH names one Node or Python release, but a command can start
/// another release the same manager installed by spelling its path, such as
/// `~/.nvm/versions/node/v22.1.0/bin/node ./node_modules/typescript/bin/tsc`.
/// Discovery that reads only the PATH never sees that release, so the sandbox
/// could not start it and the run was reviewed instead of contained. The
/// release is admitted exactly as a PATH entry naming the same `bin` would be:
/// one of the manager prefixes that grant a whole release directory, with the
/// same ownership, sealing and credential-folder checks. A program anywhere
/// else is left to the PATH.
pub(in crate::restricted_pytest) fn named_release_roots<'a>(
    programs: impl IntoIterator<Item = &'a str>,
    home: Option<&Path>,
    workspace: &Path,
) -> Vec<PathBuf> {
    let mut roots: Vec<PathBuf> = Vec::new();
    // Programs that cannot name a release are dropped before the limit, so
    // bare names ahead of a release path never push it out of the window.
    for program in programs
        .into_iter()
        .filter(|program| release_candidate(program))
        .take(RELEASE_CANDIDATE_LIMIT)
    {
        let program = Path::new(program);
        let Some(bin) = program.parent() else {
            continue;
        };
        let Ok(canonical) = bin.canonicalize() else {
            continue;
        };
        let Some(release) = canonical.parent() else {
            continue;
        };
        let managed = homes(home).iter().any(|home| {
            MANAGED_HOME_PREFIXES
                .iter()
                .filter(|(_, release_grant)| *release_grant)
                .map(|(prefix, _)| home.join(prefix))
                .any(|base| release != base && path_is_within(release, &base))
        });
        if !managed {
            continue;
        }
        // Only the manager's own grant, which leads with the release
        // directory. Any other acceptance of this `bin` belongs to the PATH.
        let Some(accepted) = accept_entry(bin, home, workspace) else {
            continue;
        };
        if accepted.first().map(PathBuf::as_path) != Some(release) {
            continue;
        }
        for root in accepted {
            if !roots.contains(&root) {
                roots.push(root);
            }
        }
    }
    roots
}

/// How many release candidates one command is read for.
const RELEASE_CANDIDATE_LIMIT: usize = 16;

/// Whether `program` is an absolute path whose parent directory is a `bin`:
/// the only shape [`named_release_roots`] can grant.
fn release_candidate(program: &str) -> bool {
    let path = Path::new(program);
    path.is_absolute()
        && path
            .parent()
            .and_then(Path::file_name)
            .is_some_and(|name| name == OsStr::new("bin"))
}

/// The absolute paths `text` holds, unquoted: the candidates
/// [`named_release_roots`] reads when a plan has only the command text.
///
/// Words split on whitespace and `;`, `&`, `|`, `(` and `)` outside quotes;
/// a quoted path keeps its spaces and delimiters. Only release candidates are
/// kept, under the same limit [`named_release_roots`] applies.
pub(in crate::restricted_pytest) fn absolute_words(text: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut word = String::new();
    let mut quote: Option<char> = None;
    for character in text.chars() {
        match quote {
            Some(open) if character == open => quote = None,
            Some(_) => word.push(character),
            None if matches!(character, '\'' | '"') => quote = Some(character),
            None if character.is_whitespace()
                || matches!(character, ';' | '&' | '|' | '(' | ')') =>
            {
                if !word.is_empty() {
                    words.push(std::mem::take(&mut word));
                }
            }
            None => word.push(character),
        }
    }
    if !word.is_empty() {
        words.push(word);
    }
    words
        .into_iter()
        .filter(|word| release_candidate(word))
        .take(RELEASE_CANDIDATE_LIMIT)
        .collect()
}

#[cfg(test)]
#[path = "user_tools_tests.rs"]
mod tests;
