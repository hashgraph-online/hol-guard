//! Contained execution of one interpreter against a private workspace copy.
//!
//! The live workspace is never granted. A bounded, handle-bound copy is staged
//! in a private directory; only that copy (read-only) and private HOME/TEMP
//! directories (read-write) are granted to a fresh LPAC AppContainer SID. The
//! rest of the user profile stays unreadable and the container requests no
//! network capability. Callers own the withholding policy and environment.
//!
//! A build run (`BuildRun`) differs in three ways. The copy is writable, so
//! the tool can write caches and its output inside it. The interpreter binary
//! and the dependency directories it needs are copied in too, because an LPAC
//! process cannot read a per-user install. After a clean exit, only the
//! declared output directories are synced back to the live workspace, through
//! handle-bound writes that never follow a link.
//!
//! An LPAC process cannot read the registry policy the loader consults when it
//! builds a module's activation context. The runner builds those contexts
//! beforehand for the installation's and the snapshot's binaries (this parses
//! manifests only and runs no module code), but recent Windows releases no
//! longer reuse them inside the container: Python's interpreter DLL then fails
//! with STATUS_ACCESS_DENIED. Every run therefore requests `registryRead`, which
//! Winsock (and so Node) needs as well. That capability also opens the user's
//! HKCU hive, including persisted environment variables, so the run starts under
//! a restricted token whose second access check admits only Users, Everyone and
//! a per-run SID: HKCU grants none of them, while machine keys, installed files
//! and the run's own staged objects do.
//!
//! A `winsock` run leaves LPAC out and starts as a plain AppContainer under
//! that same restricted token. LPAC refuses every socket, and Python's
//! `asyncio` creates one when it is imported (a pytest plugin such as anyio
//! imports it). The run still has no network capability, and the restricted
//! token still keeps the user profile and HKCU closed.
use super::AppContainer;
use crate::bound_fs::{self, Directory};
use crate::{CapturedOutput, Isolation, PinnedCommand};
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

const REPARSE_POINT: u32 = 0x400;
const MAX_ACTIVATION_ENTRIES: usize = 20_000;
const MAX_ACTIVATION_DEPTH: usize = 12;
const MAX_EXECUTABLE_BYTES: usize = 512 * 1024 * 1024;
/// Profile locations always name the private staging directories.
const PROFILE_VARIABLES: [&str; 8] = [
    "APPDATA",
    "HOME",
    "HOMEDRIVE",
    "HOMEPATH",
    "LOCALAPPDATA",
    "TEMP",
    "TMP",
    "USERPROFILE",
];

pub struct ReadonlySnapshotRun<'a> {
    pub workspace: &'a Path,
    /// Working directory inside `workspace`.
    pub cwd: &'a Path,
    /// Absolute for an installed runtime, or relative to the workspace for an
    /// executable the snapshot copy itself holds.
    pub executable: &'a Path,
    pub arguments: &'a [OsString],
    pub environment: &'a [(OsString, OsString)],
    /// Workspace-relative paths that never enter the snapshot.
    pub withhold: &'a dyn Fn(&Path) -> bool,
    pub max_entries: usize,
    pub max_bytes: usize,
    pub output_cap: usize,
    /// How long the program may run. The clock starts with the program:
    /// making its private copy takes longer than a short limit allows.
    pub time_limit: Duration,
    pub cancel: &'a AtomicBool,
    pub job_limits: guard_runtime_windows_process::ResourceLimits,
    pub build: Option<BuildRun<'a>>,
    /// Run Node as a build does: copy the executable next to the snapshot, so
    /// a per-user install the LPAC token cannot read still starts.
    pub stage_executable: bool,
    /// A virtual environment outside the workspace that the run imports from,
    /// copied beside the snapshot as `environment` (`STAGED_ENVIRONMENT`).
    pub staged_environment: Option<StagedEnvironment<'a>>,
    /// A per-user Python the run starts from a copy beside the snapshot,
    /// instead of `executable`.
    pub python: Option<StagedPython<'a>>,
    /// Repository metadata copied into the snapshot's `.git`, so that Git
    /// started by the run reads the repository's state. `None` leaves `.git`
    /// out, as the workspace copy always does.
    pub git_metadata: Option<GitMetadata<'a>>,
    /// Start without LPAC so the run can create sockets (Python's `asyncio`
    /// does on import). It keeps the restricted token and has no network
    /// capability; see the module notes.
    pub winsock: bool,
    /// What the staged Node.js, and every Node.js it starts with the run's
    /// environment, loads before its program.
    pub node_preload: Option<NodePreload<'a>>,
    /// The program's errors go to its output, as `2>&1` sends them.
    pub errors_to_output: bool,
}

/// A CommonJS text kept beside the executable, where the run can only read it.
pub struct NodePreload<'a> {
    /// [`REFUSAL_FILE`] stands for the file the text adds to, to refuse the
    /// run, inside a double-quoted JavaScript string.
    pub text: &'a str,
    /// Set when the text refused the run. Its changes are then left behind.
    pub refused: &'a std::cell::Cell<bool>,
}

/// The part of the workspace's `.git` directory a run that reads repository
/// state needs. Only the paths `keep` admits are copied; the live
/// configuration never is, because it can name credentials, helpers and
/// programs Git would start. `config` is written in its place.
pub struct GitMetadata<'a> {
    /// `.git`-relative paths copied into the snapshot.
    pub keep: &'a dyn Fn(&Path) -> bool,
    /// The configuration written as the copy's `.git/config`.
    pub config: &'a [u8],
    /// Files written into the copy's `.git` after the copy, by `.git`-relative
    /// path, such as objects prepared outside the container.
    pub files: &'a [(PathBuf, Vec<u8>)],
    pub max_entries: usize,
    pub max_bytes: usize,
}

/// The directory beside the snapshot that holds a staged environment, so a run
/// names it as `..\environment` from the snapshot root.
pub const STAGED_ENVIRONMENT: &str = "environment";
/// Stands in an environment value for the staged environment folder, which
/// only exists once the run has begun.
pub const ENVIRONMENT_FOLDER: &str = "{hol-guard-environment}";
/// Stands in a preload's text for the file that says it refused the run.
pub const REFUSAL_FILE: &str = "{hol-guard-refusal}";
/// Stands in an environment value for the run's private temporary folder.
pub const TEMPORARY_FOLDER: &str = "{hol-guard-temp}";
const NODE_PRELOAD: &str = "guard-preload.cjs";

/// A virtual environment the run imports from that does not sit in the
/// workspace. It is copied whole, links included: it is an installed tree, not
/// a checkout that could hold a second name for a withheld file.
pub struct StagedEnvironment<'a> {
    pub source: &'a Path,
    /// An environment-relative program the run starts from the copy instead
    /// of the run's own `executable`, such as a toolchain's `bin\cargo.exe`.
    /// The copy is not on the workspace, so the caller names it relative to
    /// the environment and the runner anchors it once the copy exists.
    pub executable: Option<&'a Path>,
    /// Environment-relative paths that never enter the copy.
    pub withhold: &'a dyn Fn(&Path) -> bool,
    pub max_entries: usize,
    pub max_bytes: usize,
}

pub struct BuildRun<'a> {
    /// `(live directory, workspace-relative destination)` pairs copied into
    /// the snapshot, such as a `node_modules` the workspace copy withholds.
    pub dependencies: &'a [(PathBuf, PathBuf)],
    /// Dependency-relative paths that never enter the snapshot.
    pub withhold_dependency: &'a dyn Fn(&Path) -> bool,
    pub max_dependency_entries: usize,
    pub max_dependency_bytes: usize,
    /// Workspace-relative directories published back after exit code 0.
    pub outputs: &'a [PathBuf],
    pub max_output_entries: usize,
    pub max_output_bytes: usize,
    /// Names, by their path in the workspace, that no output may change.
    pub protected: fn(&Path) -> bool,
    /// A workspace-contained run: whatever the run changed anywhere in the
    /// snapshot is copied back afterwards, through `publish_changes`, not only
    /// the declared outputs.
    pub workspace_writes: Option<super::publish_changes::WorkspaceWrites>,
    /// Do not copy the executable's image alone: an all-users interpreter the
    /// container can already read runs where it is installed, and a per-user
    /// one is copied with the libraries beside it (`python`). A copy of the
    /// image alone could not load them.
    pub executable_in_place: bool,
}

struct Limits<'a> {
    withhold: &'a dyn Fn(&Path) -> bool,
    linked: Linked,
    max_entries: usize,
    max_bytes: usize,
}

/// How the copy treats a file with more than one directory entry.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Linked {
    /// A workspace file with a second directory entry may be another name for
    /// a withheld one, such as a hardlink to `.env`, so it is left out.
    Skip,
    /// Refused by the bound read.
    Refuse,
    /// An installed environment: package installers such as uv hard-link
    /// files between their cache and every environment. Such a file is copied
    /// only when each of its names is in a cache archive or an environment's
    /// install folders; any other linked file is left out.
    PackageStores,
}

#[derive(Default)]
struct Budget {
    entries: usize,
    bytes: usize,
    stores: guard_runtime_windows_process::PackageStores,
}

pub fn run_readonly_snapshot(run: ReadonlySnapshotRun<'_>) -> io::Result<CapturedOutput> {
    run_readonly_snapshot_noted(run, &|_| {})
}

/// The temporary folder by its long name, in the plain `C:\\...` spelling; the
/// folder as the system names it when that spelling does not exist.
fn long_temporary_folder() -> PathBuf {
    let named = std::env::temp_dir();
    fs::canonicalize(&named)
        .ok()
        .and_then(|path| {
            let plain = path.to_str()?.strip_prefix(r"\\?\")?.to_owned();
            (plain.as_bytes().get(1) == Some(&b':')).then(|| PathBuf::from(plain))
        })
        .unwrap_or(named)
}

/// What a run does next, in order. A run that ends early skips the rest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadonlyStep {
    /// Makes the container and copies the workspace.
    Workspace,
    /// Copies the program and what it loads beside the snapshot.
    Program,
    /// Grants the copies and starts the program.
    Launch,
    /// The program may have run from here on.
    Running,
    /// The program ended: its writes are applied and the copies removed.
    Ended,
}

/// [`run_readonly_snapshot`], which also names each step to `note` as it
/// begins. A caller that never hears [`ReadonlyStep::Running`] had a launch
/// that failed, not a run that did.
pub fn run_readonly_snapshot_noted(
    run: ReadonlySnapshotRun<'_>,
    note: &dyn Fn(ReadonlyStep),
) -> io::Result<CapturedOutput> {
    note(ReadonlyStep::Workspace);
    let workspace = Directory::open(run.workspace)?;
    let cwd = run
        .cwd
        .strip_prefix(workspace.path())
        .map_err(|_| bound_fs::changed())?
        .to_path_buf();
    if !cwd.as_os_str().is_empty() {
        bound_fs::relative_components(&cwd)?;
    }
    // The long name of the temporary folder: a program inside the container
    // may not look up a short (8.3) one, and Cargo then cannot start rustc.
    let staging = tempfile::Builder::new()
        .prefix("hol-guard-readonly-")
        .tempdir_in(long_temporary_folder())?;
    let snapshot = staging.path().join("workspace");
    let home = staging.path().join("home");
    let temp = staging.path().join("tmp");
    for directory in [&snapshot, &home, &temp] {
        fs::create_dir(directory)?;
    }
    let mut suffix = [0u8; 12];
    getrandom::fill(&mut suffix).map_err(io::Error::other)?;
    let name = format!("hol-guard-ro-{}", hex::encode(suffix));
    let mut container = AppContainer::create(&name)?;
    // The loader and Winsock need `registryRead`; the restricted token the run
    // starts under keeps HKCU closed (see the module notes).
    container.allow_registry_read()?;
    if run.winsock {
        container.allow_winsock()?;
    }
    let staged_program = run
        .staged_environment
        .as_ref()
        .is_some_and(|environment| environment.executable.is_some());
    if run.build.is_some() {
        // Granted while empty, so every copied object inherits write access.
        container.grant(&snapshot, true, true)?;
    }
    let workspace_limits = Limits {
        withhold: run.withhold,
        linked: Linked::Skip,
        max_entries: run.max_entries,
        max_bytes: run.max_bytes,
    };
    copy_tree(
        &workspace,
        Path::new("."),
        &snapshot,
        &workspace_limits,
        &mut Budget::default(),
    )?;
    // A publishing run keeps the original root and its bound ancestry alive
    // until the child has exited and all output has been applied. A pure read
    // still releases the live side after staging.
    let live_workspace = run.build.is_some().then_some(workspace);
    if let Some(git) = &run.git_metadata {
        git::copy_git_metadata(run.workspace, &snapshot, git);
    }
    note(ReadonlyStep::Program);
    // A relative executable is one the snapshot itself holds: a virtual
    // environment's own interpreter, which the caller could not name
    // absolutely because the snapshot root is created here.
    let mut preload = None;
    // Beside the folders the run may write to, so nothing it clears away takes
    // the refusal with it.
    let refusal = staging.path().join("refusal");
    let mut executable = if run.executable.is_relative() {
        bound_fs::relative_components(run.executable)?;
        snapshot.join(run.executable)
    } else {
        run.executable.to_path_buf()
    };
    if let Some(build) = &run.build {
        let limits = Limits {
            withhold: build.withhold_dependency,
            linked: Linked::Refuse,
            max_entries: build.max_dependency_entries,
            max_bytes: build.max_dependency_bytes,
        };
        let mut budget = Budget::default();
        for (source, destination) in build.dependencies {
            bound_fs::relative_components(destination)?;
            let target = snapshot.join(destination);
            fs::create_dir_all(&target)?;
            let source = Directory::open(source)?;
            copy_tree(&source, Path::new("."), &target, &limits, &mut budget)?;
        }
    }
    if let Some(environment) = &run.staged_environment {
        let target = staging.path().join(STAGED_ENVIRONMENT);
        fs::create_dir(&target)?;
        let source = Directory::open(environment.source)?;
        copy_tree(
            &source,
            Path::new("."),
            &target,
            &Limits {
                withhold: environment.withhold,
                linked: Linked::PackageStores,
                max_entries: environment.max_entries,
                max_bytes: environment.max_bytes,
            },
            &mut Budget::default(),
        )?;
        if run.python.is_some() {
            python::rehome(&target, staging.path())?;
        }
        grant_snapshot(&container, &target)?;
        if let Some(program) = environment.executable {
            bound_fs::relative_components(program)?;
            executable = target.join(program);
        }
    }
    if let Some(installed) = &run.python {
        executable = python::stage(installed, staging.path(), &container)?;
        if let Some(environment) = installed.environment {
            bound_fs::relative_components(environment)?;
            python::rehome(&snapshot.join(environment), staging.path())?;
        }
    }
    if run.stage_executable
        || run
            .build
            .as_ref()
            .is_some_and(|build| !build.executable_in_place)
    {
        executable = stage_executable(run.executable, &staging.path().join("bin"))?;
        if let Some(node) = &run.node_preload {
            let file = executable.with_file_name(NODE_PRELOAD);
            fs::write(&file, node.text.replace(REFUSAL_FILE, &quotable(&refusal)?))?;
            preload = Some(quotable(&file)?);
            fs::write(&refusal, "")?;
            container.grant_append(&refusal)?;
        }
        grant_snapshot(&container, executable.parent().unwrap_or(staging.path()))?;
    }
    note(ReadonlyStep::Launch);
    // Each tree gets its own budget: a large base installation must not
    // leave the snapshot's own native modules without activation contexts.
    if let Some(installation) = executable.parent() {
        let mut installation_remaining = MAX_ACTIVATION_ENTRIES;
        build_activation_contexts(installation, 0, &mut installation_remaining);
    }
    let mut snapshot_remaining = MAX_ACTIVATION_ENTRIES;
    build_activation_contexts(&snapshot, 0, &mut snapshot_remaining);
    if run.staged_environment.is_some() {
        let mut environment_remaining = MAX_ACTIVATION_ENTRIES;
        build_activation_contexts(
            &staging.path().join(STAGED_ENVIRONMENT),
            0,
            &mut environment_remaining,
        );
    }
    if run.build.is_none() {
        grant_snapshot(&container, &snapshot)?;
    }
    container.grant(&home, true, true)?;
    container.grant(&temp, true, true)?;
    // Python and pytest stat the folder above the one a run works in; the
    // run may read that folder's attributes, never its listing.
    container.allow_attributes(staging.path())?;
    // Windows points an AppContainer's TEMP and LOCALAPPDATA at its package
    // folder under the supplied LOCALAPPDATA; create it inside private HOME.
    fs::create_dir_all(home.join("Packages").join(&name).join("AC").join("Temp"))?;
    // Only the caller's own values carry folder markers: the paths this
    // runner generates are never searched for them.
    let mut caller_environment = run.environment.to_vec();
    anchor_folders(
        &mut caller_environment,
        &[
            (ENVIRONMENT_FOLDER, &staging.path().join(STAGED_ENVIRONMENT)),
            (PYTHON_FOLDER, &python::folder(staging.path())),
            (TEMPORARY_FOLDER, &temp),
        ],
    );
    let mut environment = private_environment(&caller_environment, &home, &temp);
    // Git looks for a repository in every folder above the run's directory.
    // The staging folder above the snapshot is not granted, so the search
    // must stop below it: Git then reports that it finds no repository
    // instead of failing on a folder it cannot open. The leading empty entry
    // keeps Git from resolving the path, which it could not open either. Git
    // then also leaves the entry as written and compares it with its working
    // directory, which it spells with forward slashes, so this entry must too.
    let ceiling = format!(";{}", staging.path().to_string_lossy().replace('\\', "/"));
    environment.push(("GIT_CEILING_DIRECTORIES".into(), ceiling.into()));
    if run.git_metadata.is_some() {
        // The copied repository belongs to whoever owns the staging folder,
        // which an elevated session makes the Administrators group, and Git
        // refuses a repository it does not own. The container sees no
        // repository but this copy, whose configuration the caller wrote.
        environment.extend([
            ("GIT_CONFIG_COUNT".into(), "1".into()),
            ("GIT_CONFIG_KEY_0".into(), "safe.directory".into()),
            ("GIT_CONFIG_VALUE_0".into(), "*".into()),
        ]);
    }
    if run.build.is_some() && !staged_program {
        staged_search_path(&mut environment, &executable);
    }
    anchored_launcher(&mut environment, &snapshot.join(&cwd));
    if let Some(file) = &preload {
        require_first(&mut environment, file);
    }
    let arguments: Vec<&OsStr> = run.arguments.iter().map(OsString::as_os_str).collect();
    // Taken last, so the activation contexts built above are part of the
    // starting state and are never mistaken for the run's own writes.
    let manifest = match run
        .build
        .as_ref()
        .and_then(|build| build.workspace_writes.as_ref())
    {
        Some(writes) => Some(super::publish_changes::capture(
            &snapshot,
            run.withhold,
            writes,
        )?),
        None => None,
    };
    let command = PinnedCommand::new(&executable, &arguments, &snapshot.join(&cwd), &environment)?;
    let output = crate::windows::capture_noted(
        command,
        &[],
        run.output_cap,
        Instant::now() + run.time_limit,
        run.cancel,
        Isolation {
            app_container: Some(container),
            job_limits: Some(run.job_limits),
            output_per_stream: true,
            errors_to_output: run.errors_to_output,
            ..Isolation::default()
        },
        &|| note(ReadonlyStep::Running),
    )?;
    note(ReadonlyStep::Ended);
    if let Some(node) = &run.node_preload {
        node.refused.set(preload.is_some() && !untouched(&refusal));
        if node.refused.get() {
            return Ok(output);
        }
    }
    if let Some(build) = &run.build {
        let live = live_workspace.as_ref().ok_or_else(bound_fs::changed)?;
        if let (Some(writes), Some(manifest)) = (&build.workspace_writes, &manifest) {
            // A failing run keeps the writes it made, as it does on Unix, so
            // they are copied back whatever the exit status.
            if writes.refuse_withheld {
                super::withheld_left::refuse_all(
                    &snapshot,
                    run.withhold,
                    build.withhold_dependency,
                    build.dependencies,
                    build.max_dependency_entries,
                )?;
            }
            super::publish_changes::publish_changes(
                live,
                &snapshot,
                manifest,
                run.withhold,
                writes,
            )?;
        } else if output.exit_code == Some(0) && !output.timed_out {
            super::publish::publish_outputs(live, &snapshot, build, run.withhold)?;
        }
    }
    Ok(output)
}

/// Copies the admitted part of `workspace/.git` into the snapshot and writes
/// `git.config` as its configuration. A `.git` that is not a plain directory
/// (a linked worktree's `.git` file, a link) or that does not fit the budget
/// leaves the snapshot without one, so Git in the run finds no repository.
/// An LPAC process cannot read a per-user install, so the binary itself is
/// copied next to the snapshot. Only a self-contained executable such as
/// `node.exe` runs this way; it loads nothing else from its install.
fn stage_executable(source: &Path, directory: &Path) -> io::Result<PathBuf> {
    let name = source.file_name().ok_or_else(bound_fs::changed)?;
    let mut file = bound_fs::open_executable(source)?;
    fs::create_dir(directory)?;
    let target = directory.join(name);
    bound_fs::copy_executable(&mut file, MAX_EXECUTABLE_BYTES, &target)?;
    Ok(target)
}

/// The staged binary's directory and the system directories, nothing from
/// the user's own search path.
fn staged_search_path(environment: &mut Vec<(OsString, OsString)>, executable: &Path) {
    environment.retain(|(name, _)| !name.eq_ignore_ascii_case("PATH"));
    let mut path = vec![executable.parent().unwrap_or(executable).to_path_buf()];
    if let Some((_, root)) = environment
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("SystemRoot"))
    {
        let root = PathBuf::from(root);
        path.push(root.join("System32"));
        path.push(root);
    }
    if let Ok(path) = std::env::join_paths(path) {
        environment.push(("PATH".into(), path));
    }
}

/// A relative `__PYVENV_LAUNCHER__` is written against the run's directory,
/// which exists only once the snapshot does. CPython takes the value as the
/// environment's interpreter without normalizing it, and newer releases warn
/// when the prefix it derives differs in spelling from the one `site` computes,
/// so the value is made absolute inside the snapshot before the process starts.
fn anchored_launcher(environment: &mut [(OsString, OsString)], directory: &Path) {
    for (name, value) in environment.iter_mut() {
        if name.eq_ignore_ascii_case("__PYVENV_LAUNCHER__") && Path::new(value).is_relative() {
            let mut anchored = PathBuf::new();
            for component in directory.join(&*value).components() {
                match component {
                    std::path::Component::CurDir => {}
                    std::path::Component::ParentDir => {
                        anchored.pop();
                    }
                    other => anchored.push(other.as_os_str()),
                }
            }
            *value = anchored.into_os_string();
        }
    }
}

/// Links and other reparse points are never followed into the snapshot.
fn copy_tree(
    source: &Directory,
    relative: &Path,
    target: &Path,
    run: &Limits<'_>,
    budget: &mut Budget,
) -> io::Result<()> {
    let remaining = run.max_entries.saturating_sub(budget.entries);
    for name in source.entries(relative, remaining)? {
        let child = if relative == Path::new(".") {
            PathBuf::from(&name)
        } else {
            relative.join(&name)
        };
        if (run.withhold)(&child) {
            continue;
        }
        budget.entries += 1;
        if budget.entries > run.max_entries {
            return Err(budget_exceeded());
        }
        // Only sorts the entry: a stale answer is safe, because directories
        // are listed and files are read through bound opens that refuse links.
        let metadata = fs::symlink_metadata(source.path().join(&child))?;
        if metadata.file_type().is_symlink() || metadata.file_attributes() & REPARSE_POINT != 0 {
            continue;
        }
        let destination = target.join(&child);
        if metadata.is_dir() {
            fs::create_dir(&destination)?;
            copy_tree(source, &child, target, run, budget)?;
        } else if metadata.is_file() {
            let remaining = run.max_bytes.saturating_sub(budget.bytes);
            let linked = run.linked;
            let stores = &mut budget.stores;
            let path = source.path().join(&child);
            // Links are judged on the open handle before any byte is read, so
            // a skipped file never counts against the byte budget.
            let read = source.read_held(&child, remaining, |handle| {
                if guard_runtime_windows_process::is_single_link_handle(handle)? {
                    return Ok(true);
                }
                match linked {
                    Linked::Skip => Ok(false),
                    Linked::Refuse => Err(bound_fs::changed()),
                    Linked::PackageStores => stores.hold_every_link(&path),
                }
            })?;
            let Some(file) = read else {
                continue;
            };
            budget.bytes += file.bytes.len();
            fs::write(&destination, &file.bytes)?;
        }
    }
    Ok(())
}

/// Best effort: a context that cannot be built only makes that module fail to
/// load inside the container.
fn build_activation_contexts(directory: &Path, depth: usize, remaining: &mut usize) {
    if depth > MAX_ACTIVATION_DEPTH {
        return;
    }
    let Ok(entries) = fs::read_dir(directory) else {
        return;
    };
    for entry in entries.flatten() {
        if *remaining == 0 {
            return;
        }
        *remaining -= 1;
        let Ok(metadata) = entry.metadata() else {
            continue;
        };
        if metadata.file_type().is_symlink() || metadata.file_attributes() & REPARSE_POINT != 0 {
            continue;
        }
        let path = entry.path();
        if metadata.is_dir() {
            build_activation_contexts(&path, depth + 1, remaining);
        } else if path.extension().is_some_and(|extension| {
            ["pyd", "dll", "node"]
                .iter()
                .any(|known| extension.eq_ignore_ascii_case(known))
        }) {
            super::build_activation_context(&path);
        }
    }
}

/// Children first: a granted directory's protected DACL stops inheritance, so
/// granting it before its children would strip the access their grants need.
fn grant_snapshot(container: &AppContainer, directory: &Path) -> io::Result<()> {
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        let file_type = entry.file_type()?;
        if file_type.is_dir() {
            grant_snapshot(container, &entry.path())?;
        } else if file_type.is_file() {
            container.grant(&entry.path(), false, false)?;
        } else {
            return Err(bound_fs::changed());
        }
    }
    container.grant(directory, false, true)
}

/// `path` as it is written between double quotes, both in JavaScript and in
/// `NODE_OPTIONS`.
fn quotable(path: &Path) -> io::Result<String> {
    let text = path.to_str().ok_or_else(bound_fs::changed)?;
    Ok(text.replace('\\', "\\\\"))
}

/// Whether no program of the run refused it. A file that is gone, or that a
/// program closed to others, may have held a refusal.
fn untouched(refusal: &Path) -> bool {
    fs::metadata(refusal).is_ok_and(|file| file.len() == 0 && !file.permissions().readonly())
}

/// Has every Node.js the run starts load `file` before anything else. A run
/// may not read the folders above its own, so none of them resolves links.
fn require_first(environment: &mut Vec<(OsString, OsString)>, file: &str) {
    let mut options = OsString::from(format!(
        "--preserve-symlinks --preserve-symlinks-main --require \"{file}\""
    ));
    let given = |(name, _): &(OsString, OsString)| name.eq_ignore_ascii_case("NODE_OPTIONS");
    if let Some(at) = environment.iter().position(given) {
        options.push(" ");
        options.push(environment.remove(at).1);
    }
    environment.push(("NODE_OPTIONS".into(), options));
}

fn private_environment(
    source: &[(OsString, OsString)],
    home: &Path,
    temp: &Path,
) -> Vec<(OsString, OsString)> {
    let mut environment: Vec<(OsString, OsString)> = source
        .iter()
        .filter(|(name, _)| {
            !PROFILE_VARIABLES
                .iter()
                .any(|profile| name.eq_ignore_ascii_case(profile))
        })
        .cloned()
        .collect();
    for name in ["APPDATA", "HOME", "LOCALAPPDATA", "USERPROFILE"] {
        environment.push((name.into(), home.as_os_str().to_owned()));
    }
    for name in ["TEMP", "TMP"] {
        environment.push((name.into(), temp.as_os_str().to_owned()));
    }
    environment
}

/// Fills the folder names a caller could not know before the staging folder
/// existed into the values that spell them. The values are read as the wide
/// text Windows keeps, so a value that is not valid Unicode still gets its
/// markers filled and keeps every other unit as it was, and one pass over the
/// caller's text never rescans what it has just written.
fn anchor_folders(environment: &mut [(OsString, OsString)], folders: &[(&str, &Path)]) {
    let markers: Vec<(Vec<u16>, Vec<u16>)> = folders
        .iter()
        .map(|(marker, folder)| {
            (
                marker.encode_utf16().collect(),
                folder.as_os_str().encode_wide().collect(),
            )
        })
        .collect();
    for (_, value) in environment.iter_mut() {
        let wide: Vec<u16> = value.encode_wide().collect();
        let mut anchored = Vec::with_capacity(wide.len());
        let mut changed = false;
        let mut index = 0;
        'scan: while index < wide.len() {
            for (marker, replacement) in &markers {
                if wide[index..].starts_with(marker) {
                    anchored.extend_from_slice(replacement);
                    index += marker.len();
                    changed = true;
                    continue 'scan;
                }
            }
            anchored.push(wide[index]);
            index += 1;
        }
        if changed {
            *value = OsString::from_wide(&anchored);
        }
    }
}

fn budget_exceeded() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "read-only snapshot budget exceeded",
    )
}

#[cfg(test)]
#[path = "readonly_env_tests.rs"]
mod env_tests;
#[path = "readonly_git.rs"]
mod git;
#[cfg(test)]
#[path = "readonly_git_tests.rs"]
mod git_tests;
#[path = "readonly_python.rs"]
mod python;
pub use python::{StagedPython, PYTHON_FOLDER};
#[cfg(test)]
#[path = "readonly_tests.rs"]
mod tests;
#[cfg(test)]
#[path = "readonly_time_limit_tests.rs"]
mod time_limit_tests;
#[cfg(test)]
#[path = "readonly_winsock_tests.rs"]
mod winsock_tests;
