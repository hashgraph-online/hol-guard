//! Whether the contained sink can plan a run in the directory it was asked
//! from, with the runtime the session would launch.
//!
//! The evaluation and pytest profiles run with the session directory as the
//! sandbox's workspace, and their planner refuses one that is not a project
//! root: a broad or sensitive root, or a folder with no project marker and no
//! root test module, such as a folder that only holds several checkouts.
//! Handing such a call to that planner ends in a refusal the user cannot
//! approve, so the call keeps the review it had, which the general workspace
//! sandbox then takes where it admits the directory. Package hard links are
//! not a reason to widen a mandatory read-only profile to workspace writes.
use std::path::Path;

/// Profiles the sink plans against the session directory itself.
const SESSION_ROOTED: [&str; 4] = [
    "native_python_eval_readonly_containment_required",
    "native_node_eval_readonly_containment_required",
    "native_bun_eval_readonly_containment_required",
    "native_pytest_readonly_containment_required",
];

/// `false` when the sink would refuse the runtime the session `PATH` names,
/// or the directory: an existing one its planner does not take as a project
/// root, whether the session is open there or a leading `cd` enters it. Any
/// other directory change is the sink's own to re-anchor, and a directory
/// that does not exist here is not this check's to judge.
pub(super) fn sink_plans_from(
    reason: Option<&str>,
    command: Option<&str>,
    cwd: Option<&str>,
    home_dir: Option<&str>,
) -> bool {
    if runtime_refused(reason, command, cwd, home_dir) {
        return false;
    }
    if !reason.is_some_and(|reason| SESSION_ROOTED.contains(&reason)) {
        return true;
    }
    let Some(cwd) = cwd.map(Path::new).filter(|cwd| cwd.is_dir()) else {
        return true;
    };
    let entered = command.and_then(|command| {
        let command = command.trim_start();
        ["cd ", "cd\t", "pushd "]
            .iter()
            .any(|change| command.starts_with(change))
            .then_some(command)
    });
    match entered {
        None => planner_accepts(cwd, home_dir.map(Path::new)),
        Some(command) => entered_plans(command, cwd, home_dir).unwrap_or(true),
    }
}

/// Whether the sink plans a run behind a leading `cd` spelled in full, into
/// the session's folder or another of the user's projects. `None` for any
/// other `cd`.
///
/// The sink takes that `cd` off and asks again from the entered directory, so
/// its planner has to take that one. Otherwise the second answer is the
/// general workspace sandbox, which starts only at the root of a project and
/// refuses the command it was just given. Within the session's folder the
/// planner also has to take that folder, which stays the run's workspace
/// unless the `cd` enters the root of a repository inside it.
fn entered_plans(command: &str, cwd: &Path, home_dir: Option<&str>) -> Option<bool> {
    let home = home_dir?;
    let target = super::contained_wrapper_plan::leading_cd_target(command, home)?;
    let (directory, session) = (target.canonicalize().ok()?, cwd.canonicalize().ok()?);
    if !directory.is_dir() {
        return None;
    }
    let accepted = |directory: &Path| planner_accepts(directory, Some(Path::new(home)));
    if !directory.starts_with(&session) {
        super::contained_wrapper::sibling_project_root(&directory, home)
            .or_else(|| entered_scratch(command, &directory, home))?;
        return Some(accepted(&directory));
    }
    let rooted = || super::nested_project::nested_project(command, &session, home);
    Some(accepted(&directory) && (accepted(&session) || rooted().as_ref() == Some(&directory)))
}

#[cfg(unix)]
use super::entered_scratch::entered_scratch;

#[cfg(not(unix))]
fn entered_scratch(_command: &str, _folder: &Path, _home: &str) -> Option<std::path::PathBuf> {
    None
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
    let entered = home_dir.and_then(|home| entered_run(command, cwd, home));
    let (directory, command) = match &entered {
        Some((directory, core)) => (directory.as_path(), core.as_str()),
        None => (Path::new(cwd), command),
    };
    let Some(words) = launched_words(command, directory) else {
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
    contained_runtime_refused(runtime, directory, home_dir.map(Path::new), &search_path)
}

/// The folder a leading `cd` roots the run in, and the command run there, as
/// the sink takes them apart. The sink asks again from that folder, where a
/// program of the session's own project, such as its virtual environment, is
/// outside the roots. `None` when the run stays rooted at the session folder.
#[cfg(unix)]
fn entered_run(command: &str, cwd: &str, home: &str) -> Option<(std::path::PathBuf, String)> {
    if !command.trim_start().starts_with("cd") {
        return None;
    }
    let plan =
        super::contained_wrapper_plan::contained_wrapper_plan(command, cwd, None, Some(home), None);
    let peeled = plan.plan?;
    let directory = peeled.directory.canonicalize().ok()?;
    let nested = plan
        .nested_project
        .and_then(|root| root.canonicalize().ok());
    let session = Path::new(cwd).canonicalize().ok()?;
    (!directory.starts_with(session) || nested.as_ref() == Some(&directory))
        .then_some((directory, peeled.core))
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
    // `PYTHONPATH=src python -m pytest` launches the program after the setting.
    // One that sets `PATH` looks its program up elsewhere, so it is kept.
    // The sink reads a quoted path as one word, so this check does too.
    let words: Vec<String> = crate::command_launcher_floors::shlex_split(run)
        .unwrap_or_else(|_| run.split_whitespace().map(str::to_owned).collect())
        .into_iter()
        .skip_while(|word| {
            crate::command_tokens::env_assignment_name(word).is_some() && !word.starts_with("PATH=")
        })
        .collect();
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
