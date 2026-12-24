//! Whether the contained sink can plan a run in the directory it was asked
//! from, with the runtime the session would launch.
//!
//! The evaluation and pytest profiles run with the session directory as the
//! sandbox's workspace, and their planner refuses one that is not a project
//! root: a broad or sensitive root, or a folder with no project marker and no
//! root test module, such as a folder that only holds several checkouts.
//! Handing such a call to that planner ends in a refusal the user cannot
//! approve, so the call keeps the review it had, which the general workspace
//! sandbox then takes where it admits the directory. So does a call whose
//! packages these profiles cannot open on Linux (`shared_packages`).
use std::path::Path;

/// Profiles the sink plans against the session directory itself.
const SESSION_ROOTED: [&str; 4] = [
    "native_python_eval_readonly_containment_required",
    "native_node_eval_readonly_containment_required",
    "native_bun_eval_readonly_containment_required",
    "native_pytest_readonly_containment_required",
];

/// `false` when the sink would refuse the runtime the session `PATH` names,
/// the packages that runtime loads, or the directory: an existing one its
/// planner does not take as a project root. A leading directory change is the
/// sink's own to re-anchor, and a directory that does not exist here is not
/// this check's to judge.
pub(super) fn sink_plans_from(
    reason: Option<&str>,
    command: Option<&str>,
    cwd: Option<&str>,
    home_dir: Option<&str>,
) -> bool {
    if runtime_refused(reason, command, cwd, home_dir) {
        return false;
    }
    #[cfg(target_os = "linux")]
    if super::shared_packages::unreadable(reason, command, cwd) {
        return false;
    }
    if !reason.is_some_and(|reason| SESSION_ROOTED.contains(&reason)) {
        return true;
    }
    if command.is_some_and(|command| {
        let command = command.trim_start();
        command.starts_with("cd ") || command.starts_with("cd\t") || command.starts_with("pushd ")
    }) {
        return true;
    }
    let Some(cwd) = cwd.map(Path::new).filter(|cwd| cwd.is_dir()) else {
        return true;
    };
    planner_accepts(cwd, home_dir.map(Path::new))
}

#[cfg(unix)]
fn planner_accepts(cwd: &Path, home: Option<&Path>) -> bool {
    crate::restricted_pytest::contained_workspace_accepted(cwd, home)
}

/// The read-only planner exists only on Unix hosts; elsewhere the route is
/// left exactly as it was.
#[cfg(not(unix))]
fn planner_accepts(_cwd: &Path, _home: Option<&Path>) -> bool {
    true
}

/// Whether the profile `reason` names would refuse the runtime it launches.
/// Without a stamped session `PATH` nothing can be compared.
#[cfg(unix)]
fn runtime_refused(
    reason: Option<&str>,
    command: Option<&str>,
    cwd: Option<&str>,
    home_dir: Option<&str>,
) -> bool {
    use crate::restricted_pytest::{contained_runtime_refused, ContainedRuntime};
    let (Some(reason), Some(command), Some(cwd), Some(search_path)) =
        (reason, command, cwd, super::which_on_path::session_path())
    else {
        return false;
    };
    let Some(words) = launched_words(command, Path::new(cwd)) else {
        return false;
    };
    let Some(first) = words.first().map(String::as_str) else {
        return false;
    };
    // `bun test` and `bun <file>.test.ts` start Bun. Every other Node profile
    // starts Node, whatever manager or runner spelled the command.
    let bun_test = crate::contained_argv::bun_test_invocation(&words)
        || crate::contained_argv::bun_test_script_invocation(&words);
    let name = first.rsplit('/').next().unwrap_or(first);
    let node = if matches!(name, "node" | "nodejs") {
        first
    } else {
        "node"
    };
    let runtime = match reason {
        "native_python_eval_readonly_containment_required"
        | "native_pytest_readonly_containment_required"
            if name.starts_with("python") || matches!(name, "pytest" | "py.test") =>
        {
            ContainedRuntime::Python(first)
        }
        "native_bun_eval_readonly_containment_required" if name == "bun" => {
            ContainedRuntime::Bun(first)
        }
        "native_node_test_readonly_containment_required"
        | "native_package_test_readonly_containment_required"
            if bun_test =>
        {
            ContainedRuntime::Bun(first)
        }
        "native_node_eval_readonly_containment_required"
        | "native_node_test_readonly_containment_required"
        | "native_node_tool_readonly_containment_required"
        | "native_node_build_output_containment_required"
        | "native_package_test_readonly_containment_required"
        | "native_vitest_readonly_containment_required" => ContainedRuntime::Node(node),
        _ => return false,
    };
    contained_runtime_refused(
        runtime,
        Path::new(cwd),
        home_dir.map(Path::new),
        &search_path,
    )
}

/// The words the profile launches: a package test is the run its `test`
/// script spells, read from the manifest the sink reads. `None` when a
/// directory change moves that manifest somewhere this check does not read.
#[cfg(unix)]
fn launched_words(command: &str, cwd: &Path) -> Option<Vec<String>> {
    let command = command.trim_start();
    let (moved, run) = match command.split_once("&&") {
        Some((change, run)) if change.starts_with("cd ") => (true, run),
        _ => (false, command),
    };
    let words: Vec<String> = run.split_whitespace().map(str::to_owned).collect();
    if !crate::contained_package_test::is_package_test(&words) {
        return Some(words);
    }
    if moved {
        return None;
    }
    let manifest = crate::contained_runner::pkg_json::read_json_with_integrity(
        &cwd.join("package.json"),
        false,
    )
    .0;
    let scripts = manifest
        .as_ref()
        .and_then(|manifest| manifest.get("scripts"))
        .and_then(serde_json::Value::as_object);
    Some(crate::contained_package_test::resolve(&words, scripts).unwrap_or(words))
}

#[cfg(not(unix))]
fn runtime_refused(
    _reason: Option<&str>,
    _command: Option<&str>,
    _cwd: Option<&str>,
    _home_dir: Option<&str>,
) -> bool {
    false
}

#[cfg(all(test, unix))]
#[path = "contained_workspace_root_tests.rs"]
mod tests;
