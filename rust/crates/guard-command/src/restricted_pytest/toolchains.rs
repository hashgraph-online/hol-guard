//! Vetted toolchain roots a workspace sandbox may execute, derived from the
//! host PATH. A root is accepted only when it is a trusted system prefix, a
//! known version-manager directory or one of the caller's sealed tool
//! directories, and is not writable by anyone else.
use super::*;
use crate::contained_path_classes::TOOLCHAIN_READ;
use std::os::unix::fs::MetadataExt;

#[path = "hosted_tools.rs"]
mod hosted_tools;
#[path = "user_tools.rs"]
mod user_tools;
pub(in crate::restricted_pytest) use user_tools::{absolute_words, named_release_roots};
pub(super) use user_tools::{
    host_cargo_caches, host_corepack_home, host_go_module_cache, host_maven_repository,
    host_maven_wrapper_dists, host_rustup_home, is_package_tree,
};

// The toolchain read class is data (`contained_path_classes::TOOLCHAIN_READ`).
const DEVELOPER_LINKS: &[&str] = TOOLCHAIN_READ.developer_links;
const DEFAULT_DEVELOPER_DIRS: &[&str] = TOOLCHAIN_READ.default_developer_dirs;
const DEVELOPER_PREFIXES: &[&str] = TOOLCHAIN_READ.developer_prefixes;
const LINKED_FRAMEWORKS: &[(&str, &str)] = TOOLCHAIN_READ.linked_frameworks;
/// macOS gives the `admin` group write access to Homebrew and python.org
/// installs. Its members can already administer the machine, so that write
/// bit does not let anyone else plant code.
#[cfg(target_os = "macos")]
const TRUSTED_WRITER_GROUPS: &[u32] = &[0, 80];
#[cfg(not(target_os = "macos"))]
const TRUSTED_WRITER_GROUPS: &[u32] = &[0];
const MANAGED_HOME_PREFIXES: &[(&str, bool)] = TOOLCHAIN_READ.managed_home_prefixes;
const PACKAGE_SIBLINGS: &[&str] = TOOLCHAIN_READ.package_siblings;

/// Owned by root or the caller, not writable by others, and writable by its
/// group only when that group is root's or the administrators'.
fn owned_and_sealed(path: &Path) -> bool {
    let Ok(metadata) = path.metadata() else {
        return false;
    };
    let uid = nix::unistd::geteuid().as_raw();
    metadata.is_dir()
        && (metadata.uid() == 0 || metadata.uid() == uid)
        && metadata.mode() & 0o002 == 0
        && (metadata.mode() & 0o020 == 0 || TRUSTED_WRITER_GROUPS.contains(&metadata.gid()))
}

/// This account's HOME and the caller's, canonical.
fn homes(home: Option<&Path>) -> Vec<PathBuf> {
    host_home_directory()
        .into_iter()
        .chain(home.map(|h| h.canonicalize().unwrap_or_else(|_| h.to_path_buf())))
        .collect()
}

fn forbidden(path: &Path, home: Option<&Path>) -> bool {
    let homes = homes(home);
    homes.is_empty() || homes.iter().any(|h| sensitive_for_exec(path, h))
}

fn sensitive_for_exec(path: &Path, home: &Path) -> bool {
    // HOME and its ancestors would expose the whole profile directory.
    if path == home || home.ancestors().any(|ancestor| ancestor == path) {
        return true;
    }
    path.strip_prefix(home).is_ok_and(|relative| {
        relative.components().next().is_some_and(|first| {
            matches!(
                first.as_os_str().to_str(),
                Some(
                    ".aws"
                        | ".azure"
                        | ".config"
                        | ".docker"
                        | ".gnupg"
                        | ".kube"
                        | ".ssh"
                        | "Library"
                )
            )
        })
    })
}

fn accept_entry(entry: &Path, home: Option<&Path>, workspace: &Path) -> Option<Vec<PathBuf>> {
    let canonical = entry.canonicalize().ok()?;
    // Any other directory must be one of the caller's sealed tool directories.
    let user_tool = || {
        let homes = homes(home);
        user_tools::tool_root(&canonical, &homes, workspace)
            .map(|root| {
                let mut roots = vec![root.clone()];
                roots.extend(user_tools::shim_siblings(&root, &homes, workspace));
                roots
            })
            // A tool directory inside an installed dependency tree carries no
            // name of its own, so it is admitted as that tree instead.
            .or_else(|| {
                user_tools::package_tree_root(&canonical, &homes, workspace).map(|root| vec![root])
            })
    };
    if forbidden(&canonical, home)
        || !(owned_and_sealed(&canonical) || hosted_tools::open_system_directory_sealed(&canonical))
    {
        return user_tool();
    }
    if let Some(prefix) = TRUSTED_EXECUTABLE_ROOTS
        .iter()
        .find(|root| path_is_within(&canonical, root))
    {
        let mut roots = vec![canonical.clone()];
        for (owner, framework) in LINKED_FRAMEWORKS {
            let framework = Path::new(framework);
            if prefix.as_path() == Path::new(owner) && owned_and_sealed(framework) {
                roots.extend(framework.canonicalize().ok());
            }
        }
        for sibling in PACKAGE_SIBLINGS {
            let candidate = prefix.join(sibling);
            if candidate.exists() {
                if let Ok(resolved) = candidate.canonicalize() {
                    if owned_and_sealed(&resolved) && path_is_within(&resolved, prefix) {
                        roots.push(resolved);
                    }
                }
            }
        }
        // The hosted image links `go` into a system directory from its tool
        // cache; the install it points into is granted as the cache's own are.
        for install in hosted_tools::linked_installs(
            &canonical,
            Path::new(hosted_tools::HOSTED_TOOL_CACHE),
            owned_and_sealed,
        ) {
            if !roots.contains(&install) {
                roots.push(install);
            }
        }
        return Some(roots);
    }
    // The hosted image's `node` and `go` installs, granted one install at a
    // time (see `hosted_tools` for why each class of path is granted).
    if let Some(install) = hosted_tools::install_root(
        &canonical,
        Path::new(hosted_tools::HOSTED_TOOL_CACHE),
        owned_and_sealed,
    ) {
        return Some(vec![install]);
    }
    for home in home.into_iter().chain(host_home_directory().as_deref()) {
        for (prefix, grant_parent) in MANAGED_HOME_PREFIXES {
            let base = home.join(prefix);
            if !path_is_within(&canonical, &base) {
                continue;
            }
            let root = match canonical.parent() {
                Some(parent)
                    if *grant_parent
                        && canonical.file_name().and_then(OsStr::to_str) == Some("bin")
                        && parent != base
                        && path_is_within(parent, &base) =>
                {
                    parent.to_path_buf()
                }
                _ => canonical.clone(),
            };
            if owned_and_sealed(&root) && !forbidden(&root, Some(home)) {
                // A version manager's prefix holds venvs of its own, and one
                // of those can name a different version's install as its
                // `home`. The grant stops at this prefix, so without the
                // venv's own roots that interpreter stays unreachable.
                let mut roots = vec![root.clone()];
                roots.extend(external_venv(&canonical, workspace));
                return Some(roots);
            }
        }
    }
    // A venv activated outside the workspace reaches this far as an ordinary
    // sealed tool directory, which grants the `bin` the session resolves
    // `python3` in but not the interpreter that launcher links out to. The
    // sandbox could then not start it, so the run was reviewed. Granted only
    // alongside the tool directory, so a venv whose ancestry is not sealed
    // gets no grant at all.
    let mut roots = user_tool()?;
    roots.extend(external_venv(&canonical, workspace));
    Some(roots)
}

/// An external venv's own root and the interpreter install it runs, each
/// sealed against every account but this one and root.
fn external_venv(entry: &Path, workspace: &Path) -> Vec<PathBuf> {
    let roots = super::venv::external_venv_roots(entry, workspace);
    // The interpreter needs every root it was given; a run that can start but
    // cannot read its standard library would fail inside the sandbox instead.
    // Every ancestor too: a sealed directory below one another account can
    // write can be renamed away and answered with different contents, and
    // `approved_user_python_runtime` reads a managed prefix's name only.
    if roots.is_empty()
        || !roots
            .iter()
            .all(|root| root.ancestors().all(owned_and_sealed))
    {
        return Vec::new();
    }
    roots
}

/// The developer directory a `/usr/bin` shim forwards into: the one
/// `xcode-select` recorded, or the default the shims fall back to when none
/// was recorded. Sealed, so a directory someone else may write cannot decide
/// which binary a contained run executes.
pub(super) fn selected_developer_dir() -> Option<PathBuf> {
    // Every contained launch resolves its executable, and the answer is a
    // property of the host rather than of the run, so it is read once.
    static SELECTED: LazyLock<Option<PathBuf>> = LazyLock::new(read_selected_developer_dir);
    SELECTED.clone()
}

fn read_selected_developer_dir() -> Option<PathBuf> {
    let selected = DEVELOPER_LINKS
        .iter()
        .find_map(|link| fs::read_link(link).ok());
    let target = match selected {
        Some(target) => target,
        None => DEFAULT_DEVELOPER_DIRS
            .iter()
            .map(PathBuf::from)
            .find(|candidate| candidate.is_dir())?,
    };
    let resolved = target.canonicalize().ok()?;
    owned_and_sealed(&resolved).then_some(resolved)
}

/// The Xcode or CommandLineTools root `/usr/bin` shims forward into. Inside
/// an app bundle the whole bundle is granted, because the developer
/// directory loads frameworks and `Info.plist` from beside it.
pub(super) fn developer_dir() -> Option<PathBuf> {
    let resolved = selected_developer_dir()?;
    let root = developer_root(&resolved)?;
    owned_and_sealed(&root).then_some(root)
}

fn developer_root(resolved: &Path) -> Option<PathBuf> {
    let prefix = DEVELOPER_PREFIXES
        .iter()
        .map(Path::new)
        .find(|prefix| path_is_within(resolved, prefix))?;
    if prefix != Path::new("/Applications") {
        return Some(resolved.to_path_buf());
    }
    let bundle = prefix.join(resolved.strip_prefix(prefix).ok()?.components().next()?);
    (bundle.extension() == Some(OsStr::new("app"))).then_some(bundle)
}

/// A workspace venv's `bin` and the install roots its launchers link to. The
/// directory keeps its place on the sandbox PATH, because a bare `python` has
/// to find the same launcher inside the sandbox as the session found outside
/// it, and the install becomes an executable root, because that launcher is a
/// symlink to a file the workspace does not hold.
fn workspace_venv(entry: &Path, workspace: &Path) -> Option<(PathBuf, Vec<PathBuf>)> {
    let canonical = entry.canonicalize().ok()?;
    if !path_is_within(&canonical, workspace) {
        return None;
    }
    let roots = super::venv::workspace_base_roots(&canonical, workspace);
    // The interpreter needs every root it was given; a run that can start but
    // cannot read its standard library would fail inside the sandbox instead.
    (!roots.is_empty() && roots.iter().all(|root| owned_and_sealed(root)))
        .then_some((canonical, roots))
}

/// A directory of the workspace's own that the session finds its tools in,
/// such as `node_modules/.bin`. It needs no grant, because the sandbox reads
/// and runs the workspace already; what it needs is its place on the sandbox
/// PATH, so a bare `vite` or `tsc` resolves to the same file inside the
/// sandbox that the session resolved outside it. Without it the sandbox
/// cannot start the program the command names, and ordinary project work is
/// contained and then refused.
fn workspace_tools(entry: &Path, workspace: &Path) -> Option<PathBuf> {
    let canonical = entry.canonicalize().ok()?;
    // A directory anyone else can write could answer for a project's tool
    // with a file the session never saw.
    (path_is_within(&canonical, workspace) && owned_and_sealed(&canonical)).then_some(canonical)
}

/// Keep `canonical` on the sandbox PATH, in the place the session gave it.
fn keep_entry(entries: &mut Vec<String>, canonical: &Path) {
    let text = canonical.to_string_lossy().into_owned();
    if !text.contains(':') && !entries.contains(&text) {
        entries.push(text);
    }
}

/// Executable roots and the sandbox PATH for `search_path`, plus the developer
/// directory and Corepack's cache. Entries that fail any check are dropped,
/// so their tools are simply unavailable.
pub(super) fn workspace_exec_roots(
    search_path: &str,
    home: Option<&Path>,
    workspace: &Path,
    text: Option<&str>,
    go: bool,
    cargo: bool,
    maven: bool,
) -> (Vec<PathBuf>, String) {
    let mut roots: Vec<PathBuf> = Vec::new();
    let mut entries: Vec<String> = Vec::new();
    for entry in search_path.split(':').take(64) {
        let path = Path::new(entry);
        if !path.is_absolute() {
            continue;
        }
        if path_is_within(path, workspace) {
            if let Some((bin, installs)) = workspace_venv(path, workspace) {
                keep_entry(&mut entries, &bin);
                for install in installs {
                    if !roots.contains(&install) {
                        roots.push(install);
                    }
                }
            } else if let Some(bin) = workspace_tools(path, workspace) {
                keep_entry(&mut entries, &bin);
            }
            continue;
        }
        let Some(accepted) = accept_entry(path, home, workspace) else {
            if let Some(system) = super::launch_roots::system_program_directory(path) {
                keep_entry(&mut entries, &system);
            }
            continue;
        };
        if let Ok(canonical) = path.canonicalize() {
            keep_entry(&mut entries, &canonical);
        }
        for root in accepted {
            if !roots.contains(&root) {
                roots.push(root);
            }
        }
    }
    // A venv the command starts by its own path, such as `.venv/bin/pytest`,
    // never reaches the loop above when the session's PATH does not name it.
    // The install its launchers link to becomes an executable root; its `bin`
    // stays off the sandbox PATH, so a bare name still resolves inside the
    // sandbox to the file the session resolved outside it. Only the venvs
    // `text` starts a program from are read: a command that names none is
    // planned without the interpreter prefixes the others link out to.
    for bin in super::venv::workspace_resident_bins(workspace, text) {
        let Some((_, installs)) = workspace_venv(&bin, workspace) else {
            continue;
        };
        for install in installs {
            if !roots.contains(&install) {
                roots.push(install);
            }
        }
    }
    // A release a version manager installed that the command starts by its
    // own path, with no PATH entry naming it.
    if let Some(text) = text {
        for root in named_release_roots(
            absolute_words(text).iter().map(String::as_str),
            home,
            workspace,
        ) {
            if !roots.contains(&root) {
                roots.push(root);
            }
        }
    }
    for system in ["/usr/bin", "/bin"] {
        if !entries.iter().any(|entry| entry == system) {
            entries.push(system.to_owned());
        }
    }
    super::developer_shim::developer_tools_ahead_of_shims(&mut entries);
    roots.extend(developer_dir());
    // Corepack's shims (`pnpm`, `yarn`) read the package manager they run
    // from its cache; the launch environment points `COREPACK_HOME` there.
    if let Some(cache) = host_corepack_home() {
        if !roots.contains(&cache) {
            roots.push(cache);
        }
    }
    // A Go build compiles the dependency sources in the module cache; the
    // launch environment points `GOMODCACHE` there and writes its own build
    // cache into the private directory instead. Only a run that names the
    // toolchain gets it: the cache holds whatever `go mod download` fetched,
    // private modules included, and nothing else in a workspace reads it.
    if go {
        if let Some(cache) = host_go_module_cache() {
            if !roots.contains(&cache) {
                roots.push(cache);
            }
        }
    }
    // A Cargo build compiles the crate sources in the registry and runs the
    // rustup toolchain that resolves beside them. The launch environment
    // links both into the private `CARGO_HOME` the run writes. Only a run
    // that reaches the toolchain gets them: the registry holds whatever the
    // host has fetched, a private registry or a git dependency included, and
    // a workspace that compiles no crate has nothing to read there.
    if cargo {
        for (_, cache) in host_cargo_caches() {
            if !roots.contains(&cache) {
                roots.push(cache);
            }
        }
        if let Some(rustup) = host_rustup_home() {
            if !roots.contains(&rustup) {
                roots.push(rustup);
            }
        }
    }
    // A Maven build resolves its dependencies from the local repository the
    // host has already filled. The launch environment points the run's own
    // local repository at a private directory with this one linked in, and
    // runs offline. Only a run that reaches Maven gets it: the repository
    // holds whatever the host has fetched, an internal artifact included.
    // A wrapper run executes the Maven the project pins from the distribution
    // the host has already unpacked, which the launch environment reaches
    // through the run's own Maven user home.
    if maven {
        for cache in [host_maven_repository(), host_maven_wrapper_dists()]
            .into_iter()
            .flatten()
        {
            if !roots.contains(&cache) {
                roots.push(cache);
            }
        }
    }
    (roots, entries.join(":"))
}

/// The child of each cargo cache that cargo fills as it works: it unpacks a
/// crate the cache collector has pruned back into the registry's `src`, and
/// checks a git dependency out again under `checkouts`. Linking either of
/// those whole would leave the run reading a directory it has to write.
const CARGO_WRITTEN_CHILDREN: &[(&str, &str)] = &[("registry", "src"), ("git", "checkouts")];

/// Where a contained run reaches a host cache through its own directory
/// instead of the real HOME, as `(link, target)` pairs the launcher creates
/// before the command starts.
///
/// Cargo takes its locks at the top of `CARGO_HOME` and so needs one it can
/// write, but it reads fetched crates from `registry` and `git` below the
/// same directory. The run therefore gets a private `CARGO_HOME` holding
/// links to what the host has already fetched, which the plan grants
/// read-only; nothing else in `~/.cargo`, `credentials.toml` above all, comes
/// with them.
///
/// `granted` is the plan's own executable roots, so a cache the plan did not
/// grant is not linked either: a run that compiles no crate reaches neither
/// the registry nor the link that would name it.
pub(super) fn private_links(private_tmp: &Path, granted: &[PathBuf]) -> Vec<(PathBuf, PathBuf)> {
    let home = super::environment::cargo_home(private_tmp);
    let mut links = maven_links(private_tmp, granted);
    links.extend(
        host_cargo_caches()
            .into_iter()
            .filter(|(_, cache)| granted.iter().any(|root| cache.starts_with(root)))
            .flat_map(|(name, cache)| {
                let written = CARGO_WRITTEN_CHILDREN
                    .iter()
                    .find_map(|(cache, child)| (*cache == name).then_some(*child));
                cache_links(&home.join(name), &cache, written)
            }),
    );
    links
}

/// The links that put the host's Maven repository and wrapper distributions
/// below directories of the run's own. Maven writes its resolver locks and the
/// artifacts it builds at the top of the local repository, and a wrapper run
/// writes a lock beside the distribution it unpacks, so the run gets both
/// directories of its own, each holding a link to the entries the host already
/// has. `granted` is the plan's own executable roots, so a run that compiles
/// no Java project reaches neither directory nor a link that would name one.
fn maven_links(private_tmp: &Path, granted: &[PathBuf]) -> Vec<(PathBuf, PathBuf)> {
    let repository = (
        host_maven_repository(),
        super::environment::maven_repository(private_tmp),
    );
    let dists = (
        host_maven_wrapper_dists(),
        super::environment::maven_user_home(private_tmp)
            .join("wrapper")
            .join("dists"),
    );
    [repository, dists]
        .into_iter()
        .filter_map(|(host, local)| Some((host?, local)))
        .filter(|(host, _)| granted.iter().any(|root| host.starts_with(root)))
        .flat_map(|(host, local)| {
            fs::read_dir(&host)
                .into_iter()
                .flatten()
                .flatten()
                .map(move |entry| (local.join(entry.file_name()), entry.path()))
        })
        .collect()
}

/// The links that put one host cache below `link`. The directory cargo writes
/// into is rebuilt as the run's own, holding a link to each entry the host
/// already fetched, so cargo can unpack or check out a missing one beside
/// them instead of failing on a read-only directory. Every other child is
/// linked whole, and so is a cache whose contents cannot be read.
fn cache_links(link: &Path, cache: &Path, written: Option<&str>) -> Vec<(PathBuf, PathBuf)> {
    let (Some(written), Ok(children)) = (written, fs::read_dir(cache)) else {
        return vec![(link.to_owned(), cache.to_owned())];
    };
    let mut links = Vec::new();
    for child in children.flatten() {
        let name = child.file_name();
        if name.as_os_str() != OsStr::new(written) {
            links.push((link.join(&name), child.path()));
            continue;
        }
        let branch = link.join(&name);
        for group in fs::read_dir(child.path()).into_iter().flatten().flatten() {
            let branch = branch.join(group.file_name());
            for entry in fs::read_dir(group.path()).into_iter().flatten().flatten() {
                links.push((branch.join(entry.file_name()), entry.path()));
            }
        }
    }
    links
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};

    fn dir_with(mode: u32) -> tempfile_like::Dir {
        tempfile_like::Dir::new(mode)
    }

    /// Minimal temp directory without an extra dependency.
    mod tempfile_like {
        use super::*;
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        pub(super) struct Dir(pub PathBuf);
        impl Dir {
            pub(super) fn new(mode: u32) -> Self {
                let path = std::env::temp_dir().join(format!(
                    "guard-toolchain-{}-{}",
                    std::process::id(),
                    NEXT.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                ));
                let _ = fs::remove_dir_all(&path);
                fs::create_dir_all(&path).unwrap();
                fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
                Self(path.canonicalize().unwrap())
            }
        }
        impl Drop for Dir {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
    }

    #[test]
    fn rejects_world_writable_and_home_entries() {
        let open = dir_with(0o777);
        assert!(!owned_and_sealed(&open.0));
        let sealed = dir_with(0o755);
        assert!(owned_and_sealed(&sealed.0));
        assert!(sensitive_for_exec(&sealed.0, &sealed.0));
        assert!(sensitive_for_exec(sealed.0.parent().unwrap(), &sealed.0));
        assert!(sensitive_for_exec(&sealed.0.join(".ssh"), &sealed.0));
        assert!(!sensitive_for_exec(&sealed.0.join("tool"), &sealed.0));
    }

    #[test]
    fn group_write_is_trusted_only_for_administrator_groups() {
        let shared = dir_with(0o775);
        let gid = shared.0.metadata().unwrap().gid();
        assert_eq!(
            owned_and_sealed(&shared.0),
            TRUSTED_WRITER_GROUPS.contains(&gid)
        );
        assert!(!owned_and_sealed(&dir_with(0o757).0));
    }

    #[test]
    fn developer_directories_grant_their_app_bundle() {
        assert_eq!(
            developer_root(Path::new("/Applications/Xcode-beta.app/Contents/Developer")),
            Some(PathBuf::from("/Applications/Xcode-beta.app"))
        );
        assert_eq!(
            developer_root(Path::new("/Library/Developer/CommandLineTools")),
            Some(PathBuf::from("/Library/Developer/CommandLineTools"))
        );
        assert_eq!(
            developer_root(Path::new("/Applications/Tools/Developer")),
            None
        );
        assert_eq!(
            developer_root(Path::new("/opt/Xcode.app/Contents/Developer")),
            None
        );
    }

    /// Cargo unpacks a crate the collector pruned back into `registry/src`,
    /// so that directory has to be the run's own, holding a link to each
    /// crate the host already has. What cargo only reads is linked whole.
    #[test]
    fn the_directory_cargo_fills_is_rebuilt_from_its_entries() {
        let host = dir_with(0o755);
        let registry = host.0.join("registry");
        fs::create_dir_all(registry.join("cache/index.crates.io-6f17d22bba15001f")).unwrap();
        fs::create_dir_all(registry.join("src/index.crates.io-6f17d22bba15001f/serde-1.0.0"))
            .unwrap();
        let mut links = cache_links(
            Path::new("/sandbox/.cargo/registry"),
            &registry,
            Some("src"),
        );
        links.sort();
        assert_eq!(
            links,
            vec![
                (
                    PathBuf::from("/sandbox/.cargo/registry/cache"),
                    registry.join("cache")
                ),
                (
                    PathBuf::from(
                        "/sandbox/.cargo/registry/src/index.crates.io-6f17d22bba15001f/serde-1.0.0"
                    ),
                    registry.join("src/index.crates.io-6f17d22bba15001f/serde-1.0.0")
                ),
            ]
        );
        assert_eq!(
            cache_links(Path::new("/sandbox/.cargo/git"), &registry, None),
            vec![(PathBuf::from("/sandbox/.cargo/git"), registry.clone())]
        );
        assert_eq!(
            cache_links(
                Path::new("/sandbox/.cargo/registry"),
                &host.0.join("missing"),
                Some("src")
            ),
            vec![(
                PathBuf::from("/sandbox/.cargo/registry"),
                host.0.join("missing")
            )]
        );
    }

    #[test]
    fn a_release_the_command_starts_by_its_path_is_an_executable_root() {
        // The session PATH names another release, or none; the command
        // starts this one by spelling its path.
        let home = dir_with(0o755);
        let release = home.0.join(".nvm/versions/node/v22.1.0");
        fs::create_dir_all(release.join("bin")).unwrap();
        let other = home.0.join("tools/bin");
        fs::create_dir_all(&other).unwrap();
        let workspace = Path::new("/nonexistent-workspace");
        let roots = |text: &str| {
            workspace_exec_roots(
                "",
                Some(&home.0),
                workspace,
                Some(text),
                false,
                false,
                false,
            )
            .0
        };
        let named = format!(
            "{}/bin/node ./node_modules/typescript/bin/tsc --noEmit",
            release.display()
        );
        assert!(roots(&named).contains(&release), "{named}");
        assert!(roots(&format!("'{}/bin/node' x.js", release.display())).contains(&release));
        // A bare name is the PATH's to resolve, and a directory outside a
        // version manager's prefix gets no grant from being named.
        assert!(!roots("node ./x.js").contains(&release));
        assert_eq!(
            roots(&format!("{}/node x.js", other.display())),
            roots("true")
        );
    }

    #[test]
    fn unlisted_and_symlinked_entries_are_dropped() {
        let home = dir_with(0o755);
        let outside = dir_with(0o755);
        let link = home.0.join("link");
        symlink(&outside.0, &link).unwrap();
        let (roots, path) = workspace_exec_roots(
            &format!("{}:relative/bin", link.display()),
            Some(&home.0),
            Path::new("/nonexistent-workspace"),
            None,
            false,
            false,
            false,
        );
        assert!(!roots.contains(&outside.0) && !roots.contains(&link));
        // A macOS host with a sealed developer directory lists its tools
        // just ahead of the `/usr/bin` shims.
        let mut expected = vec!["/usr/bin".to_owned(), "/bin".to_owned()];
        super::super::developer_shim::developer_tools_ahead_of_shims(&mut expected);
        assert_eq!(path, expected.join(":"));
    }

    /// A scratch tree whose ancestry is sealed, so a tool directory below it
    /// is granted at all. `/tmp` is world-writable on Linux, where the crate
    /// directory serves instead; with no sealed base there is nothing to
    /// measure, and CI must provide one.
    struct Scratch(PathBuf);

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn scratch() -> Option<Scratch> {
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let bases = [
            std::env::temp_dir(),
            PathBuf::from(env!("CARGO_MANIFEST_DIR")),
        ];
        let Some(base) = bases
            .iter()
            .filter_map(|base| base.canonicalize().ok())
            .find(|base| base.ancestors().all(owned_and_sealed))
        else {
            assert!(
                std::env::var_os("CI").is_none(),
                "the venv exec-root tests need a sealed scratch base on CI"
            );
            eprintln!("skipping venv exec-root test: no sealed scratch base");
            return None;
        };
        let root = base.join(format!(
            ".scratch-venv-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).unwrap();
        Some(Scratch(root.canonicalize().unwrap()))
    }

    /// A trusted interpreter install the host really has, so a venv may name
    /// it as its `home` the way one made from the system Python does.
    fn trusted_interpreter_home() -> Option<PathBuf> {
        Path::new("/usr/bin/python3")
            .is_file()
            .then(|| Path::new("/usr/bin").canonicalize().ok())
            .flatten()
    }

    /// A session that activated a venv outside the workspace resolves a bare
    /// `python3` to that venv's launcher, which is a symlink to an
    /// interpreter installed elsewhere. Granting the `bin` directory alone
    /// left the sandbox unable to start it, so `python3 -m unittest` in the
    /// workspace was judged unreachable and reviewed instead of contained.
    #[test]
    fn an_external_venv_grants_its_interpreter_install() {
        let Some(interpreter) = trusted_interpreter_home() else {
            assert!(
                std::env::var_os("CI").is_none(),
                "the venv exec-root tests need a trusted /usr/bin/python3 on CI"
            );
            return;
        };
        let Some(scratch) = scratch() else {
            return;
        };
        let home = scratch.0.join("home");
        let workspace = scratch.0.join("workspace");
        let venv = scratch.0.join("venv");
        let bin = venv.join("bin");
        for directory in [&home, &workspace, &bin, &venv.join("lib/python3")] {
            fs::create_dir_all(directory).unwrap();
        }
        symlink("/usr/bin/python3", bin.join("python3")).unwrap();
        fs::write(
            venv.join("pyvenv.cfg"),
            format!("home = {}\n", interpreter.display()),
        )
        .unwrap();
        let (roots, path) = workspace_exec_roots(
            &bin.to_string_lossy(),
            Some(&home),
            &workspace,
            None,
            false,
            false,
            false,
        );
        // The venv itself, for the packages the run imports, and the install
        // its launcher links out to, for the interpreter and its library.
        let granted = super::venv::external_venv_roots(&bin, &workspace);
        assert!(roots.contains(&venv), "{roots:?} from {granted:?}");
        assert!(roots.contains(&interpreter), "{roots:?} from {granted:?}");
        // Kept in place on the sandbox PATH, so a bare `python3` resolves
        // inside the sandbox to the launcher the session resolved outside it.
        assert!(
            path.split(':').any(|entry| Path::new(entry) == bin),
            "{path}"
        );
    }

    /// The grant is a venv's, not any sealed directory's: a `bin` whose
    /// parent holds something no venv holds keeps the tool directory alone.
    #[test]
    fn a_directory_that_is_not_a_venv_grants_no_install() {
        let (Some(scratch), Some(interpreter)) = (scratch(), trusted_interpreter_home()) else {
            return;
        };
        let home = scratch.0.join("home");
        let workspace = scratch.0.join("workspace");
        let tools = scratch.0.join("tools");
        let bin = tools.join("bin");
        for directory in [&home, &workspace, &bin] {
            fs::create_dir_all(directory).unwrap();
        }
        fs::write(tools.join("notes.txt"), "").unwrap();
        fs::write(
            tools.join("pyvenv.cfg"),
            format!("home = {}\n", interpreter.display()),
        )
        .unwrap();
        let (roots, _) = workspace_exec_roots(
            &bin.to_string_lossy(),
            Some(&home),
            &workspace,
            None,
            false,
            false,
            false,
        );
        assert!(roots.contains(&bin), "{roots:?}");
        assert!(!roots.contains(&tools), "{roots:?}");
    }

    #[test]
    fn the_go_module_cache_is_an_executable_root_only_for_a_go_run() {
        // The cache holds whatever `go mod download` fetched, a private
        // module included, and the plan grants each root as executable.
        let Some(cache) = host_go_module_cache() else {
            return;
        };
        let (without, _) = workspace_exec_roots(
            "",
            None,
            Path::new("/nonexistent"),
            None,
            false,
            false,
            false,
        );
        let (with, _) = workspace_exec_roots(
            "",
            None,
            Path::new("/nonexistent"),
            None,
            true,
            false,
            false,
        );
        assert!(!without.contains(&cache));
        assert!(with.contains(&cache));
    }

    #[test]
    fn the_cargo_caches_are_executable_roots_only_for_a_cargo_run() {
        // The registry holds whatever the host fetched, a private registry or
        // a git dependency included, so a workspace that compiles no crate
        // neither executes there nor gets a link that names it.
        let caches = host_cargo_caches();
        if caches.is_empty() {
            return;
        }
        let (without, _) = workspace_exec_roots(
            "",
            None,
            Path::new("/nonexistent"),
            None,
            false,
            false,
            false,
        );
        let (with, _) = workspace_exec_roots(
            "",
            None,
            Path::new("/nonexistent"),
            None,
            false,
            true,
            false,
        );
        for (_, cache) in &caches {
            assert!(!without.contains(cache));
            assert!(with.contains(cache));
        }
        assert!(private_links(Path::new("/sandbox"), &without).is_empty());
        assert!(!private_links(Path::new("/sandbox"), &with).is_empty());
    }

    #[test]
    fn the_maven_repository_is_an_executable_root_only_for_a_maven_run() {
        // The repository holds the jars a build resolved, a plugin that the
        // run executes included, and the wrapper distributions hold the Maven
        // a `mvnw` run executes, so a workspace that builds no Maven project
        // neither executes in either nor gets a link that names one.
        let Some(repository) = host_maven_repository() else {
            return;
        };
        let (without, _) = workspace_exec_roots(
            "",
            None,
            Path::new("/nonexistent"),
            None,
            false,
            false,
            false,
        );
        let (with, _) = workspace_exec_roots(
            "",
            None,
            Path::new("/nonexistent"),
            None,
            false,
            false,
            true,
        );
        assert!(!without.contains(&repository));
        assert!(with.contains(&repository));
        let dists = host_maven_wrapper_dists();
        if let Some(dists) = &dists {
            assert!(!without.contains(dists));
            assert!(with.contains(dists));
        }
        let sandbox = Path::new("/sandbox");
        let local = super::super::environment::maven_repository(sandbox);
        let wrapper = super::super::environment::maven_user_home(sandbox)
            .join("wrapper")
            .join("dists");
        assert!(private_links(sandbox, &with).iter().all(|(link, target)| {
            (link.starts_with(&local) && target.starts_with(&repository))
                || dists
                    .as_ref()
                    .is_some_and(|dists| link.starts_with(&wrapper) && target.starts_with(dists))
        }));
        assert!(private_links(sandbox, &without).is_empty());
    }
}
