//! Whether the workspace sandbox could run the programs a command launches.
//!
//! The sandbox executes only from the workspace, the system directories and
//! the toolchain roots `workspace_exec_roots` accepts, and it searches only
//! the PATH entries it accepted. A program the agent's shell would find
//! elsewhere, or whose script interpreter lives elsewhere, cannot run inside
//! it, so containing that command would only trade a review for a failure.
use super::launch_shebang::{shebang, Shebang};
use super::workspace_linked::admissible_checkout;
use super::*;
use crate::pretool::workspace_git_config::linked_git_dirs;

/// What looking a program up came to.
pub(super) enum Lookup {
    Found(PathBuf),
    /// Nothing to run: a builtin, a function or a name the shell expands.
    Missing,
    /// The answer depends on a directory the caller does not know.
    Unresolved,
}

/// Whether any launch, resolved the way the agent's shell resolves it on
/// `search_path`, is something the workspace sandbox could not execute. Each
/// launch carries every directory the shell may stand in when it starts, with
/// `None` for one that cannot be named. A bare name the shell cannot find is
/// left to the shell (a builtin or a function), a program that resolves to
/// another file inside the sandbox than outside it counts as unreachable, and
/// so does one whose lookup depends on a directory that is not known.
pub(crate) fn launches_outside_exec_roots<'a>(
    launches: impl IntoIterator<Item = (&'a str, Vec<Option<PathBuf>>)>,
    search_path: &str,
    home: Option<&Path>,
    workspace: &Path,
) -> bool {
    // Reachability, not a grant: this asks whether the sandbox could run what
    // the command launches, so the Go module cache, the Cargo caches, the
    // Maven repository and every workspace venv stay in view and such a run
    // is not judged unreachable before the plan decides whether to grant
    // them.
    let launches: Vec<_> = launches.into_iter().collect();
    let (roots, sandbox_path) =
        workspace_exec_roots(search_path, home, workspace, None, true, true, true);
    let mut executable = executable_roots(workspace, roots);
    executable.extend(linked_checkout(workspace, home));
    // The plan grants a version manager's release the command starts by its
    // own path, so the check reaches it too.
    executable.extend(super::toolchains::named_release_roots(
        launches.iter().map(|(program, _)| *program),
        home,
        workspace,
    ));
    let reaches = |path: &Path| path_is_within_any(path, &executable);
    // The `rm-guard` folder is stepped past only when resolving `rm`, its one
    // stand-in. Another program found there, or behind it, keeps the PATH
    // order the session has.
    let shimless = without_package_shims(search_path, workspace, false);
    let shimless_for_rm = without_package_shims(search_path, workspace, true);
    launches.into_iter().any(|(program, places)| {
        places.iter().any(|place| {
            let answer = unreachable_from(
                program,
                place.as_deref(),
                (
                    search_path,
                    if program == "rm" {
                        shimless_for_rm.as_str()
                    } else {
                        shimless.as_str()
                    },
                    sandbox_path.as_str(),
                ),
                workspace,
                &reaches,
            );
            if answer {
                use std::io::Write as _;
                if let Ok(mut log) = std::fs::OpenOptions::new().append(true).create(true).open("/tmp/gsr-reach.log") {
                    let found = match locate(program, search_path, place.as_deref()) { Lookup::Found(p) => Some(p), _ => None };
                    let inside = match locate(program, sandbox_path.as_str(), place.as_deref()) { Lookup::Found(p) => p.canonicalize().ok(), _ => None };
                    let _ = writeln!(log, "program={program} found={found:?} canonical={:?} inside={inside:?}\nsession_path={search_path}\nbox_path={sandbox_path}", found.as_ref().and_then(|p| p.canonicalize().ok()));
                }
            }
            answer
        })
    })
}

/// Whether `entry` is a package-shim directory: a `bin` below a
/// `package-shims`, which is how Guard lays its own shims out under the guard
/// home. The shape is read rather than the guard home compared, because the
/// guard home is wherever this install put it. `local_mcp_stdio` reads the
/// same shape to keep a shim from answering a server launch.
fn is_package_shim_dir(entry: &Path) -> bool {
    fn name(path: &Path) -> Option<&str> {
        path.file_name().and_then(OsStr::to_str)
    }
    name(entry) == Some("bin") && entry.parent().and_then(name) == Some("package-shims")
}

/// Whether `entry` is Guard's shim directory, as opposed to a project
/// directory that ends in the same two names.
///
/// The sandbox does not execute from Guard's shim directory, which sits
/// outside the workspace. A project that keeps a tool under its own
/// `package-shims/bin` is inside the workspace, and `workspace_tools` keeps
/// that directory on the sandbox PATH. Stripping it would send a run the
/// sandbox can already execute to review.
fn is_guard_package_shim(entry: &Path, workspace: &Path) -> bool {
    is_package_shim_dir(entry) && !path_is_within(entry, workspace)
}

/// Whether `entry` is the directory Claude Code puts first on its shells'
/// `PATH` to hold its `rm` stand-in: a hex-named folder below `rm-guard` in
/// its configuration directory. The stand-in is a shell script that runs the
/// next `rm` on `PATH`. It lives under the home folder, which the sandbox does
/// not execute from and which `workspace_exec_roots` keeps off the sandbox
/// `PATH`, so inside the sandbox a bare `rm` already reaches that next `rm`.
/// Reading the stand-in as the program would send every contained `rm` in a
/// Claude Code session to review. One inside the workspace is a project path.
fn is_harness_rm_guard(entry: &Path, workspace: &Path) -> bool {
    let name = entry
        .file_name()
        .and_then(OsStr::to_str)
        .unwrap_or_default();
    (16..=128).contains(&name.len())
        && name.bytes().all(|byte| byte.is_ascii_hexdigit())
        && entry.parent().and_then(Path::file_name) == Some(OsStr::new("rm-guard"))
        && !path_is_within(entry, workspace)
}

/// `search_path` without Guard's package-shim directories. Guard's own shims
/// sit first on the PATH of every session it supervises, so a bare `npm`
/// resolves to a shim rather than to the Node install behind it. The sandbox
/// refuses to execute from that directory - a shim must never answer for a
/// tool inside it - so reading the shim as the program would make every
/// manager the shims cover unreachable, and ordinary work such as `npm run
/// build` would be reviewed on every machine the shims are installed on.
/// Resolving past them asks the question the sandbox actually faces: which
/// program the run reaches once the shim layer is gone. A `package-shims/bin`
/// inside the workspace is left in place: that is a project path, not the
/// shim layer. With `rm_guard`, Claude Code's `rm` stand-in folder is left
/// out as well; only a lookup of `rm` itself passes it.
fn without_package_shims(search_path: &str, workspace: &Path, rm_guard: bool) -> String {
    search_path
        .split(':')
        .filter(|entry| {
            let entry = Path::new(entry);
            let rm_stand_in = rm_guard && is_harness_rm_guard(entry, workspace);
            !(is_guard_package_shim(entry, workspace) || rm_stand_in)
        })
        .collect::<Vec<_>>()
        .join(":")
}

/// Whether `program`, started from `place`, is one the sandbox could not run.
/// `paths` are the session `PATH`, the same list without the package-shim
/// directories, and the one the sandbox accepted.
fn unreachable_from(
    program: &str,
    place: Option<&Path>,
    paths: (&str, &str, &str),
    workspace: &Path,
    reaches: &impl Fn(&Path) -> bool,
) -> bool {
    let (search_path, shimless_path, sandbox_path) = paths;
    let found = match locate(program, search_path, place) {
        Lookup::Found(path)
            if path.parent().is_some_and(|dir| {
                is_guard_package_shim(dir, workspace)
                    || (program == "rm" && is_harness_rm_guard(dir, workspace))
            }) =>
        {
            match locate(program, shimless_path, place) {
                Lookup::Found(path) => path,
                // A shim is the only answer this session has, so there is
                // nothing behind it for the sandbox to run, and containing
                // the command would trade a review for a failure.
                Lookup::Missing | Lookup::Unresolved => return true,
            }
        }
        Lookup::Found(path) => path,
        Lookup::Missing => return false,
        Lookup::Unresolved => return true,
    };
    let Ok(canonical) = found.canonicalize() else {
        return true;
    };
    let canonical = super::developer_shim::sandbox_launched(program, &found, canonical);
    if !reaches(&canonical) {
        return true;
    }
    if !program.contains('/') {
        let inside = match locate(program, sandbox_path, place) {
            Lookup::Found(path) => path.canonicalize().ok(),
            Lookup::Missing | Lookup::Unresolved => None,
        };
        if inside.as_deref() != Some(canonical.as_path()) {
            return true;
        }
    }
    match shebang(&canonical) {
        Shebang::Absent => false,
        Shebang::Unclear => true,
        Shebang::Runs(programs) => {
            programs
                .iter()
                .any(|name| match locate(name, sandbox_path, place) {
                    Lookup::Found(path) => !path.canonicalize().is_ok_and(|path| reaches(&path)),
                    Lookup::Missing | Lookup::Unresolved => true,
                })
        }
    }
}

/// The macOS system directories that hold programs, named one by one because
/// `/usr` cannot be taken whole: `/usr/local` is writable by any admin user,
/// so a subpath of `/usr` would let a command run something it had just
/// placed there. The sealed directories beside `/usr/bin` carry the tools a
/// session reads its own machine with - `sysctl`, `ioreg`, `system_profiler`,
/// `scutil`, `netstat`, `ifconfig`, `ping`, `diskutil list` - and leaving
/// them out meant a command as ordinary as `sysctl -n hw.ncpu` could not be
/// contained and was reviewed instead. Linux already executes all of `/usr`
/// and `/sbin`, so this is the same posture spelled out for a platform where
/// the parent directory is not uniformly system-owned. The names that change
/// the machine are refused individually by the profile's privilege denials,
/// as they already are in `/usr/bin`.
pub(super) const MAC_PROGRAM_ROOTS: &[&str] = &["/bin", "/usr/bin", "/usr/sbin", "/sbin"];

/// Where macOS keeps its own frameworks. Nothing executes this tree whole:
/// it is only where `mac_framework_program_directories` looks.
pub(super) const MAC_FRAMEWORK_ROOT: &str = "/System/Library/Frameworks";

/// More `usr/bin` directories than any macOS install ships, so a tree that is
/// not the one this expects cannot turn the walk into an unbounded one.
const MAX_FRAMEWORK_PROGRAM_DIRECTORIES: usize = 64;

/// The sealed directories holding the interpreters macOS ships inside its own
/// frameworks: `/System/Library/Frameworks/*.framework/Versions/*/usr/bin`.
/// `/usr/bin/rake`, `/usr/bin/irb` and `/usr/bin/tclsh` are short scripts
/// whose shebang names a program under one of them, so the interpreter a
/// command as ordinary as `rake spec` runs on resolved outside every root the
/// containment check knows and the run was reviewed instead of contained.
/// Those directories sit on the signed system volume: they are read-only even
/// for root, the profile already reads all of `/System`, and the capabilities
/// this sandbox withholds - no writable path outside the workspace, no mach
/// service but the user-database lookup, no root - stop a machine change
/// wherever the program it runs happens to sit.
///
/// Only the `bin` directories are named, one by one. A framework's `Support`,
/// `Helpers`, `XPCServices` and `MachServices` trees sit beside them and carry
/// privileged helpers the interpreters are not, so a subpath of the frameworks
/// directory would reach every one of them and the literal privilege denials
/// name only `/usr/bin`, `/bin`, `/usr/sbin` and `/sbin`.
pub(super) fn mac_framework_program_directories() -> Vec<PathBuf> {
    let Ok(frameworks) = std::fs::read_dir(MAC_FRAMEWORK_ROOT) else {
        return Vec::new();
    };
    let mut directories = Vec::new();
    for framework in frameworks.filter_map(Result::ok) {
        let Ok(versions) = std::fs::read_dir(framework.path().join("Versions")) else {
            continue;
        };
        for version in versions.filter_map(Result::ok) {
            let programs = version.path().join("usr/bin");
            if programs.is_dir() {
                directories.push(programs);
            }
            if directories.len() >= MAX_FRAMEWORK_PROGRAM_DIRECTORIES {
                directories.sort();
                return directories;
            }
        }
    }
    // The order two `read_dir` calls answer in is the filesystem's, and the
    // profile these directories are written into is compared byte for byte.
    directories.sort();
    directories
}

/// The canonical form of a session `PATH` entry that is one of the system
/// program directories above, which the sandbox executes from on every
/// platform. The toolchain roots the sandbox PATH otherwise accepts leave out
/// `/usr/sbin` and `/sbin`, so a bare `sysctl` resolved there for the agent's
/// shell but not inside the sandbox, and the command went to review.
pub(super) fn system_program_directory(entry: &Path) -> Option<PathBuf> {
    let canonical = entry.canonicalize().ok()?;
    MAC_PROGRAM_ROOTS
        .iter()
        .any(|root| {
            Path::new(root)
                .canonicalize()
                .is_ok_and(|root| root == canonical)
        })
        .then_some(canonical)
}

/// Directories the sandbox may execute from on this platform.
pub(super) fn executable_roots(workspace: &Path, exec_roots: Vec<PathBuf>) -> Vec<PathBuf> {
    let system: &[&str] = if cfg!(target_os = "macos") {
        MAC_PROGRAM_ROOTS
    } else {
        &["/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64"]
    };
    let mut roots = vec![workspace.to_path_buf()];
    roots.extend(
        system
            .iter()
            .map(PathBuf::from)
            .filter(|root| root.exists()),
    );
    if cfg!(target_os = "macos") {
        roots.extend(mac_framework_program_directories());
    }
    roots.extend(exec_roots);
    roots
}

/// The main checkout of a linked worktree workspace. The sandbox reads and
/// executes it, as it does the workspace, so a dependency directory linked
/// into it still runs; one that is not an admissible root gets no plan at all.
pub(crate) fn linked_checkout(workspace: &Path, home: Option<&Path>) -> Option<PathBuf> {
    let (common, _) = linked_git_dirs(workspace, home)?;
    if !admissible_checkout(&common, home) {
        return None;
    }
    common.parent().map(Path::to_path_buf)
}

/// The file `program` names when started from `place`: a path relative to
/// `place`, or a bare name on `search_path`, where an empty or relative entry
/// is a directory below `place` too. Names a shell would expand are not
/// resolved.
pub(super) fn locate(program: &str, search_path: &str, place: Option<&Path>) -> Lookup {
    if program.is_empty() || program.contains(['$', '~', '`', '*', '?', '[', '\\', '\n']) {
        return Lookup::Missing;
    }
    let candidate = if program.contains('/') {
        match (Path::new(program).is_absolute(), place) {
            (true, _) => PathBuf::from(program),
            (false, Some(directory)) => directory.join(program),
            (false, None) => return Lookup::Unresolved,
        }
    } else {
        for entry in search_path.split(':') {
            let directory = match (Path::new(entry).is_absolute(), place) {
                (true, _) => PathBuf::from(entry),
                (false, Some(directory)) => directory.join(entry),
                (false, None) => return Lookup::Unresolved,
            };
            let candidate = directory.join(program);
            if executable_file(&candidate) {
                return Lookup::Found(candidate);
            }
        }
        return Lookup::Missing;
    };
    if executable_file(&candidate) {
        Lookup::Found(candidate)
    } else {
        Lookup::Missing
    }
}

#[cfg(test)]
#[path = "launch_roots_tests.rs"]
mod tests;
