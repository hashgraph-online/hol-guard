//! Restricted execution admission, environment filtering and runtime read grants.

use std::env;
use std::ffi::OsStr;
use std::fs;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use regex::Regex;

use crate::workspace_roots::{
    host_home_directory, workspace_admissible, workspace_is_broad_or_sensitive_for_home,
};

// ---------------------------------------------------------------------------
// `restricted_pytest_model.py` literals consumed by this module (:31-89).
// ---------------------------------------------------------------------------

pub const PYTEST_SANDBOX_UNAVAILABLE_REASON_CODE: &str = "pytest_restricted_sandbox_unavailable";
pub const PYTEST_INVALID_COMMAND_REASON_CODE: &str = "pytest_restricted_invalid_command";
pub const PYTEST_INVALID_WORKSPACE_REASON_CODE: &str = "pytest_restricted_invalid_workspace";
pub const PYTEST_EXTERNAL_PYTHONPATH_REASON_CODE: &str = "pytest_restricted_external_pythonpath";

/// `RestrictedPytestBackend` (:37).
pub type RestrictedPytestBackend = &'static str;

// The launcher names this module admits are the ones `pytest_argv` reads a
// whole command with, so both answer the same question from one declaration.
pub(crate) use crate::pytest_argv::{PYTEST_EXECUTABLE_NAMES, PYTHON_EXECUTABLE_PATTERN};

const PROJECT_WORKSPACE_MARKERS: &[&str] = &[
    ".git",
    "pyproject.toml",
    "pytest.ini",
    "setup.cfg",
    "setup.py",
    "tox.ini",
    "package.json",
];

static TRUSTED_EXECUTABLE_ROOTS: LazyLock<Vec<PathBuf>> = LazyLock::new(|| {
    vec![
        PathBuf::from("/bin"),
        PathBuf::from("/opt/homebrew"),
        PathBuf::from("/opt/hostedtoolcache/Python"),
        PathBuf::from("/System"),
        PathBuf::from("/usr/bin"),
        PathBuf::from("/usr/local"),
    ]
});

// ---------------------------------------------------------------------------
// `RestrictedPytestError` (restricted_pytest_model.py :95).
// ---------------------------------------------------------------------------

/// `RestrictedPytestError` — reason-coded fail-closed error.
use crate::restricted_command::{normalized_command, RestrictedPytestError};

// ---------------------------------------------------------------------------
// Path/executable primitives used below.
// ---------------------------------------------------------------------------

/// `Path.expanduser`: POSIX `~`/`~/` expansion against `$HOME`.
fn expand_user(path: &Path) -> PathBuf {
    let text = path.to_string_lossy();
    if text == "~" {
        if let Some(home) = env::var_os("HOME") {
            return PathBuf::from(home);
        }
        return path.to_path_buf();
    }
    if let Some(rest) = text.strip_prefix("~/") {
        if let Some(home) = env::var_os("HOME") {
            return Path::new(&home).join(rest);
        }
    }
    path.to_path_buf()
}

/// `Path.absolute()`: anchor to cwd without resolving parent components.
fn path_absolute(path: &Path) -> PathBuf {
    let joined = if path.is_absolute() {
        path.to_path_buf()
    } else {
        env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("/"))
            .join(path)
    };
    let absolute: PathBuf = joined.components().collect();
    if joined.to_string_lossy().starts_with("//") && !joined.to_string_lossy().starts_with("///") {
        PathBuf::from(format!("/{}", absolute.display()))
    } else {
        absolute
    }
}

/// POSIX `os.path.normpath`: collapse `.`, redundant separators, and `..`
/// lexically (no filesystem access).
fn normpath(path: &Path) -> PathBuf {
    let text = path.to_string_lossy();
    let rooted = text.starts_with('/');
    let mut stack: Vec<String> = Vec::new();
    for part in text.split('/') {
        match part {
            "" | "." => continue,
            ".." => {
                if stack.last().map(|p| p.as_str() != "..").unwrap_or(false) {
                    stack.pop();
                } else if !rooted {
                    stack.push("..".to_owned());
                }
            }
            other => stack.push(other.to_owned()),
        }
    }
    let body = stack.join("/");
    if rooted {
        PathBuf::from(format!("/{body}"))
    } else if body.is_empty() {
        PathBuf::from(".")
    } else {
        PathBuf::from(body)
    }
}

/// `Path.resolve(strict=False)` — POSIX canonicalize that tolerates missing
/// trailing components (lexically normalizes the unresolved tail).
fn resolve_nonstrict(path: &Path) -> Result<PathBuf, std::io::Error> {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        env::current_dir()?.join(path)
    };
    let parts = |path: &Path| {
        path.components()
            .filter_map(|part| match part {
                std::path::Component::Normal(value) => Some(value.to_os_string()),
                std::path::Component::ParentDir => Some(std::ffi::OsString::from("..")),
                _ => None,
            })
            .collect::<Vec<_>>()
    };
    let mut pending: std::collections::VecDeque<_> = parts(&absolute).into();
    let mut resolved = PathBuf::from("/");
    let mut links = 0;
    while let Some(part) = pending.pop_front() {
        if part == ".." {
            resolved.pop();
            continue;
        }
        let candidate = resolved.join(part);
        match fs::symlink_metadata(&candidate) {
            Ok(metadata) if metadata.is_symlink() => {
                links += 1;
                if links > 40 {
                    return Err(std::io::Error::from_raw_os_error(libc::ELOOP));
                }
                let target = fs::read_link(&candidate)?;
                if target.is_absolute() {
                    resolved = PathBuf::from("/");
                }
                for part in parts(&target).into_iter().rev() {
                    pending.push_front(part);
                }
            }
            Err(error) if error.raw_os_error() == Some(libc::ELOOP) => return Err(error),
            _ => resolved = candidate,
        }
    }
    Ok(resolved)
}

/// `shutil.which(value)`: locate `value` on `PATH` honoring PATHEXT-free
/// POSIX semantics (existence + executable bit).
fn shutil_which(value: &str, path_env: Option<&str>) -> Option<PathBuf> {
    if value.contains('/') || value.contains('\\') {
        let candidate = Path::new(value);
        return executable_file(candidate).then(|| candidate.to_path_buf());
    }
    let path = path_env
        .map(|p| p.to_owned())
        .or_else(|| env::var("PATH").ok())
        .unwrap_or_else(|| "/bin:/usr/bin".to_owned());
    for entry in path.split(':') {
        let directory = if entry.is_empty() { "." } else { entry };
        let candidate = Path::new(directory).join(value);
        if executable_file(&candidate) {
            return Some(candidate);
        }
    }
    None
}

fn executable_file(candidate: &Path) -> bool {
    match candidate.metadata() {
        Ok(metadata) => metadata.is_file() && metadata.mode() & 0o111 != 0,
        Err(_) => false,
    }
}

#[cfg(all(test, target_os = "macos"))]
mod app_bundle_rg_tests;
mod authority;
mod borrowed_modules;
mod contained;
#[cfg(test)]
mod contained_tests;
#[cfg(test)]
mod contained_tsx_tests;
mod credentials;
mod denial_tag;
mod derived_roots;
mod developer_shim;
mod environment;
mod executables;
mod framework_grants;
mod git_folders;
pub use git_folders::is_git_folder_head;
mod git_plan;
#[cfg(target_os = "linux")]
mod image_owner;
mod inline_git;
#[cfg(test)]
mod inline_git_tests;
#[cfg(test)]
mod inline_venv_tests;
mod launch_roots;
mod launch_shebang;
mod mapping;
mod mapping_digest;
mod mapping_elf;
mod mapping_snapshot;
#[cfg(test)]
mod mapping_tests;
mod node_tool_plan;
mod paths;
#[cfg(test)]
mod producer_resolved_tests;
mod profiles;
#[cfg(test)]
pub(crate) use profiles::workspace_profile::protected_patterns;
pub use profiles::workspace_profile::{carries_server_setting, server_setting};
mod startup_modules;
#[cfg(target_os = "linux")]
mod system_python_modules;
mod system_tools;
#[cfg(all(test, unix))]
mod system_tools_tests;
mod toolchains;
mod user_site;
mod validation;
mod venv;
pub mod venv_record;
mod workspace;
mod workspace_fit;
mod workspace_grant;
pub use workspace_grant::state_dir as workspace_grant_state_dir;
mod workspace_grant_launch;
mod workspace_linked;
mod workspace_linux;
mod workspace_overlay;
mod workspace_overlay_op;
mod workspace_overlay_paths;
mod workspace_shell;
pub use workspace_linked::linked_git_journal_scope;
pub use workspace_overlay_paths::{overlay_changes, OverlayChange};
pub use workspace_shell::{
    changes_the_shell, workspace_shell, workspace_shell_argv, workspace_shell_script,
};
pub fn evaluate_with_deadline(
    operation: &str,
    input: &serde_json::Value,
    deadline: std::time::Instant,
) -> serde_json::Value {
    mapping::evaluate(operation, input, deadline).unwrap_or_else(|| {
        #[allow(unused_mut)]
        let mut reply = evaluate(operation, input);
        #[cfg(target_os = "linux")]
        if operation == "runtime_roots" {
            system_python_modules::add(&mut reply, input, deadline);
        }
        reply
    })
}
pub use authority::evaluate;
/// A sink asks the resident about a plan's argv as the caller spelled it.
pub use contained::planned_route_argv;
#[cfg(unix)]
pub(crate) use contained::{contained_runtime_refused, ContainedRuntime};
pub use denial_tag::{is_denial_tag, DENIAL_TAG_PREFIX};
pub(crate) use derived_roots::declared as declared_roots;
pub(crate) use environment::box_caches;
/// The runtime proves the Git executable, so it hands its own trust check in.
pub use git_plan::{prepare_git, GitBinaryTrust};
pub(crate) use launch_roots::{launches_outside_exec_roots, linked_checkout};
pub use mapping::evidence as mapping_evidence;
/// The Windows planner in `guard-runtime` decides the same question about the
/// same argv, so it reads it here rather than keeping a second copy.
pub use validation::python_args_target_pytest;
pub use workspace::{workspace_scratch_root, workspace_script_reads};
#[cfg(test)]
pub(crate) use workspace_fit::test_bounds;
#[cfg(all(test, target_os = "macos"))]
pub(crate) use workspace_fit::workspace_fits;
pub(crate) use workspace_fit::{fit_bounds, retry_bounds, workspace_fit, Bounds, Fit};
pub(crate) use workspace_linux::available as linux_workspace_sandbox_available;

/// Whether the contained planner takes `workspace` as a project root, so the
/// hook can keep a review the sink would only refuse.
pub(crate) fn contained_workspace_accepted(workspace: &Path, home: Option<&Path>) -> bool {
    validation::resolve_workspace_with_home(workspace, home).is_ok()
}
/// The runtime's own contained sink makes an overlay's layers and removes
/// them, so it removes them the way the Linux backend's own probe does
/// rather than keeping a second copy of the kernel's work-directory rule.
pub use workspace_linux::remove_overlay_root as remove_workspace_overlay_root;
/// The runtime runs the Linux box's relay to the egress broker under this
/// mode, at the path the box sees it.
pub use workspace_linux::PIN_CHECK_VERB;
/// Why this host cannot start the Linux box, for a status.
pub use workspace_linux::{box_outage, BoxOutage, OVERLAY_BOX_VERB};
/// The backends the runtime mounts an overlay for, and their check.
pub use workspace_linux::{is_overlay_backend, trusted_overlay_backend};
pub use workspace_linux::{
    EGRESS_FORWARDER_IN_BOX, EGRESS_FORWARD_VERB, ENVELOPE_BROKER_SOCKET, ENVELOPE_HOOK_SOCKET,
    ENVELOPE_PROBE, ENVELOPE_TRUST_DIR, STRICT_VM_MARKER,
};
#[cfg(test)]
mod parity_tests;
use executables::*;
use paths::*;
use toolchains::{is_package_tree, workspace_exec_roots};
use validation::*;
