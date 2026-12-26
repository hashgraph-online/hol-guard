//! The workspace sandbox plan, admitted only when it runs exactly the
//! authorized command.

use sha2::{Digest, Sha256};

use crate::contained_workspace_grant_plan::ExpectedGrant;

use super::*;

/// A plan `prepare_workspace_contained` returned and the checks admitted.
pub(super) struct Plan {
    /// Checked on every host, because the plan is one contract; read only by
    /// the Seatbelt profile this host builds from it.
    #[cfg_attr(target_os = "linux", allow(dead_code))]
    pub(super) profile_version: String,
    pub(super) capabilities: Value,
    pub(super) argv: Vec<String>,
    pub(super) prefix: Option<String>,
    /// The Git steps a publish chain runs on the host once the checks pass.
    pub(super) suffix: Option<String>,
    pub(super) bootstrap: Option<Value>,
    pub(super) backend_executable: String,
    pub(super) sandbox_path: String,
    pub(super) linked_git: Value,
    pub(super) exec_roots: Value,
    pub(super) read_only_roots: Value,
    pub(super) write_denials: Value,
    /// Each outside file in `read_only_roots`, as it was when the plan was
    /// checked.
    pub(super) pinned_reads: Vec<Pinned>,
    /// The temporary folder the command moves into, or null.
    pub(super) scratch_root: Value,
}

/// The argv that runs `text` with the shell the plan's own command has.
pub(super) fn shell_argv(text: &str) -> Outcome<Vec<String>> {
    guard_command::restricted_pytest::workspace_shell_argv(text)
        .ok_or_else(|| Failure::invalid(PLAN_MISMATCH))
}

/// With `publish`, the plan runs only the checks before the Git steps it
/// names, and neither bootstraps nor prefixes them.
pub(super) fn validated_plan(
    plan: Value,
    command: &str,
    workspace: &str,
    publish: bool,
    grant: Option<&ExpectedGrant>,
    home: Option<&str>,
) -> Outcome<Plan> {
    let Value::Object(mut plan) = plan else {
        return Err(Failure::invalid(INVALID_PLAN));
    };
    // Present only for a command that moves into a temporary folder.
    let scratch_root = plan.remove("scratch_root");
    let mut keys: Vec<&str> = plan.keys().map(String::as_str).collect();
    keys.sort_unstable();
    let mut expected = PLAN_FIELDS;
    expected.sort_unstable();
    if keys != expected {
        return Err(Failure::invalid(INVALID_PLAN));
    }
    // A base plan without a decided grant; with one, a plan widened by it.
    let scripts = crate::contained_workspace_grant_plan::grant_script_roots(&plan, grant)
        .ok_or_else(|| Failure::invalid(INVALID_PLAN))?;
    let mismatch = || Failure::invalid(PLAN_MISMATCH);
    let suffix = match &plan["native_suffix"] {
        Value::Null if !publish => None,
        Value::String(suffix) if publish => Some(suffix.clone()),
        _ => return Err(mismatch()),
    };
    let command = match &suffix {
        Some(suffix) if plan["prefix_command"].is_null() && plan["bootstrap_git"].is_null() => {
            super::split::checks(command, suffix).ok_or_else(mismatch)?
        }
        Some(_) => return Err(mismatch()),
        None => command,
    };
    let argv: Vec<String> = match &plan["command"] {
        Value::Array(items) => items
            .iter()
            .map(|item| item.as_str().map(str::to_owned))
            .collect::<Option<_>>()
            .ok_or_else(mismatch)?,
        _ => return Err(mismatch()),
    };
    let script =
        guard_command::restricted_pytest::workspace_shell_script(&argv).ok_or_else(mismatch)?;
    let bootstrap = match plan.remove("bootstrap_git") {
        Some(Value::Null) | None => None,
        Some(value) => Some(value),
    };
    let prefix = match &plan["prefix_command"] {
        Value::Null => None,
        Value::String(prefix)
            if bootstrap.is_some()
                && command.starts_with(prefix.as_str())
                && prefix.chars().count() + script.chars().count() < command.chars().count() =>
        {
            Some(prefix.clone())
        }
        _ => return Err(mismatch()),
    };
    // Taken before the grants are derived again below, so what the screens
    // read there is no older than what is pinned here.
    let mut pinned_reads = pin(&plan["read_only_roots"]);
    pinned_reads.extend(pin(&json!([scratch_root])));
    let script_bound = if bootstrap.is_none() {
        script == command
    } else {
        command.ends_with(script)
    };
    let backend = plan["backend"].as_str();
    if HOST_BACKEND.is_none()
        || backend != HOST_BACKEND
        || plan["command_sha256"].as_str() != Some(hex::encode(Sha256::digest(script)).as_str())
        || !script_bound
        || plan["workspace"]
            .as_str()
            .is_none_or(|text| py_normal(text) != workspace)
        || plan["allowed_executables"] != json!([])
        || !read_grants_match(&scripts, command, workspace, home)
        || !scratch_matches(scratch_root.as_ref(), command, workspace, home)
        || !(plan["linked_git"].is_null() || linked_git(&plan["linked_git"]))
    {
        return Err(mismatch());
    }
    let text = |value: &Value| value.as_str().map(str::to_owned);
    Ok(Plan {
        profile_version: text(&plan["profile_version"])
            .ok_or_else(|| Failure::invalid(INVALID_PLAN))?,
        capabilities: plan["capabilities"].clone(),
        prefix,
        suffix,
        bootstrap,
        backend_executable: text(&plan["backend_executable"])
            .ok_or_else(|| Failure::invalid(INVALID_PLAN))?,
        sandbox_path: text(&plan["sandbox_path"]).ok_or_else(|| Failure::invalid(INVALID_PLAN))?,
        linked_git: plan["linked_git"].clone(),
        exec_roots: plan["exec_roots"].clone(),
        read_only_roots: plan["read_only_roots"].clone(),
        pinned_reads,
        scratch_root: scratch_root.unwrap_or(Value::Null),
        write_denials: plan["write_denials"].clone(),
        argv,
    })
}

/// One granted path: what stood there when the plan was checked.
pub(super) struct Pinned {
    path: PathBuf,
    identity: Option<[u64; 4]>,
}

/// Device, inode, file type and, for a file, its link count, never through a
/// link. A file swapped, replaced by a link or given a second name changes one
/// of them. Writes into the same file do not: a live log stays readable, and
/// whoever can rewrite it can already read what it is given to read.
fn identity(path: &Path) -> Option<[u64; 4]> {
    crate::contained_pin_check::identity(path)
}

fn pin(roots: &Value) -> Vec<Pinned> {
    roots
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(|root| Pinned {
            path: PathBuf::from(root),
            identity: identity(Path::new(root)),
        })
        .collect()
}

/// Pins for the paths a run is lent, which the box reads like the granted ones.
/// The loan is of the path the command names, so one that now goes through a
/// link has nothing to compare and refuses the launch.
pub(super) fn pin_lent(lent: &[PathBuf]) -> Vec<Pinned> {
    lent.iter()
        .map(|path| Pinned {
            path: path.clone(),
            identity: identity(path)
                .filter(|_| path.canonicalize().is_ok_and(|opened| opened == *path)),
        })
        .collect()
}

/// The pins the box compares with what it mounted. A path with nothing to
/// compare, or with a name the command line cannot carry, refuses the launch.
#[cfg(target_os = "linux")]
pub(super) fn pins_for_box(pinned: &[Pinned]) -> Outcome<Value> {
    pinned
        .iter()
        .map(|read| {
            let path = read.path.to_str();
            let path = path.ok_or_else(|| Failure::invalid(INVALID_PLAN))?;
            let identity = read.identity;
            let identity = identity.ok_or_else(|| Failure::invalid(super::READS_CHANGED))?;
            Ok(json!({"path": path, "identity": identity}))
        })
        .collect::<Outcome<Vec<_>>>()
        .map(Value::Array)
}

/// A pin for a name the plan's text cannot carry.
#[cfg(all(test, target_os = "linux"))]
pub(super) fn pin_path_for_test(path: &Path) -> Vec<Pinned> {
    vec![Pinned {
        path: path.to_path_buf(),
        identity: identity(path),
    }]
}

#[cfg(test)]
pub(super) fn pin_for_test(path: &Path) -> Vec<Pinned> {
    pin(&serde_json::json!([path]))
}

/// Whether every granted path is still the one the plan was checked with. A
/// path that was not there to check has nothing to compare, so it is never
/// unchanged: the profile grants the name, and a file could appear under it.
pub(super) fn reads_unchanged(pinned: &[Pinned]) -> bool {
    pinned
        .iter()
        .all(|read| read.identity.is_some() && identity(&read.path) == read.identity)
}

/// Links each granted file under the account home into the private home at
/// the same relative path, so `~/name` and `$HOME/name` open it in the box.
/// Called before anything runs there, so no run has placed a link on the way.
/// A link that cannot be made only leaves the command unable to find the file.
pub(super) fn link_home_reads(private_home: &Path, home: &Path, pinned: &[Pinned]) {
    for read in pinned.iter().filter(|read| read.path.is_file()) {
        let Ok(relative) = read.path.strip_prefix(home) else {
            continue;
        };
        let link = private_home.join(relative);
        let Some(parent) = link.parent() else {
            continue;
        };
        if std::fs::create_dir_all(parent).is_ok() {
            let _ = std::os::unix::fs::symlink(&read.path, &link);
        }
    }
}

/// The plan grants read access to exactly the scripts outside the workspace
/// that the authorized command launches, and to nothing else.
fn read_grants_match(granted: &Value, command: &str, workspace: &str, home: Option<&str>) -> bool {
    *granted == json!([])
        || guard_command::restricted_pytest::workspace_script_reads(
            command,
            Path::new(workspace),
            home.map(Path::new),
        )
        .is_some_and(|expected| *granted == json!(expected))
}

/// A plan's temporary folder is the one the authorized command moves into.
fn scratch_matches(
    named: Option<&Value>,
    command: &str,
    workspace: &str,
    home: Option<&str>,
) -> bool {
    named.is_none_or(|named| {
        guard_command::restricted_pytest::workspace_scratch_root(
            command,
            Path::new(workspace),
            home.map(Path::new),
        )
        .is_some_and(|expected| *named == json!(expected))
    })
}

/// A linked worktree's shared `.git` and admin entry, as the plan names them.
pub(super) fn linked_git(value: &Value) -> bool {
    value.as_object().is_some_and(|entries| {
        entries.len() == 2
            && ["common", "admin"].iter().all(|name| {
                entries
                    .get(*name)
                    .and_then(Value::as_str)
                    .is_some_and(|path| path.starts_with('/'))
            })
    })
}

pub(super) fn plan_paths(value: &Value) -> Outcome<Vec<String>> {
    let Value::Array(items) = value else {
        return Err(Failure::invalid(INVALID_PLAN));
    };
    items
        .iter()
        .map(|item| item.as_str().map(|text| wire_path(Path::new(text))))
        .collect::<Option<_>>()
        .ok_or_else(|| Failure::invalid(INVALID_PLAN))
}

/// The sibling repository the call runs in: the one a plain command's
/// absolute script or tool lies in, or the one a leading `cd` enters below
/// its root. The edge roots that call's sandbox there, so the sink plans and
/// runs the whole text, `cd` included, from that root, as Guard's own sink
/// does.
pub(super) fn sibling_root(
    payload: &Map<String, Value>,
    workspace: &str,
    home: &Path,
) -> Option<PathBuf> {
    let command = payload.get("tool_input")?.get("command")?.as_str()?;
    let at = Path::new(workspace);
    guard_command::contained_box_fit::whole_text_folder(command, at, home).filter(|root| root != at)
}

/// The sibling repository a call's leading `cd` enters below its root, which
/// the native sink runs the call from (`sibling_root`).
pub(crate) fn entered_sibling(command: &str, workspace: &str, home: &str) -> Option<PathBuf> {
    let plan =
        guard_command::pretool::contained_wrapper_plan(command, workspace, None, Some(home), None);
    if plan.anchored_sibling_root.is_some() {
        return None;
    }
    guard_command::contained_box_fit::entered_sibling(&plan, workspace, home)
}

#[cfg(test)]
#[path = "contained_workspace_sink_sibling_tests.rs"]
mod sibling_tests;

#[cfg(test)]
#[path = "contained_workspace_sink_pin_tests.rs"]
mod pin_tests;
