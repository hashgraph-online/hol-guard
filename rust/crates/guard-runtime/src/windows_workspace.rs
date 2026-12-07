//! Windows planner for the workspace sandbox.
//!
//! macOS and Linux run the whole command text in a shell inside the sandbox. An
//! AppContainer has no shell, so the pre-tool hook admits only the command
//! lists `guard_command::pretool::windows_workspace::split` reads, and this
//! planner reads the same list again and gives each local tool run its own
//! `workspace-contained-v1` plan for the snapshot runner. The sink steps the
//! list: `cd` moves the next run's directory, each run is one runner launch
//! with its own private copy of the root, and whatever a run changed there is
//! copied back after it ends.
use crate::windows_node_build::{
    dependencies, node_executable, runtime_option, staged_entry, tool_entry,
};
use crate::windows_readonly::{canonical, first_on_path, workspace_and_cwd, BACKEND};
use guard_command::pretool::windows_workspace::{
    is_scratch_target, split_with_hosts, Action, Link, Program, Run, Stderr,
};
use guard_command::restricted_command::RestrictedPytestError;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

pub(crate) const PROFILE: &str = "workspace-contained-v1";
const INVALID: &str = "pytest_restricted_invalid_command";
const UNAVAILABLE: &str = "pytest_restricted_sandbox_unavailable";

fn error(reason_code: &str, message: &str) -> RestrictedPytestError {
    RestrictedPytestError {
        reason_code: reason_code.to_owned(),
        message: message.to_owned(),
    }
}

fn unavailable() -> RestrictedPytestError {
    error(
        UNAVAILABLE,
        "The local install cannot be staged for protected execution on Windows.",
    )
}

fn text<'a>(input: &'a Value, key: &str) -> Option<&'a str> {
    input.get(key).and_then(Value::as_str)
}

fn node_unavailable() -> RestrictedPytestError {
    error(UNAVAILABLE, "The Node.js runtime could not be resolved.")
}

fn run_plan(
    run: &Run,
    root: &Path,
    backend: &Path,
    node: Option<&Path>,
    bun: Option<&Path>,
    search_path: &str,
) -> Result<Value, RestrictedPytestError> {
    let (workspace, cwd) = workspace_and_cwd(root, &run.cwd)?;
    if let Program::Python {
        interpreter,
        runtime_arguments,
        source,
        environment,
        timeout_seconds,
    } = &run.program
    {
        // The runner starts an all-users Python on the private copy and
        // copies its changes back; there is no install to stage.
        let executable = crate::windows_readonly::resolve_executable(interpreter, search_path)?;
        let mut command = vec![executable.to_string_lossy().into_owned()];
        command.extend(runtime_arguments.iter().cloned());
        command.push("-c".to_owned());
        command.push(source.clone());
        return Ok(json!({
            "profile_version": PROFILE,
            "backend": BACKEND,
            "backend_executable": backend,
            "workspace": workspace,
            "cwd": cwd,
            "executable": executable,
            "command": command,
            // The runner takes the import path as its own option, never from
            // the caller's settings, and checks it names a folder of the copy.
            // The last assignment wins, as in the shell.
            "python_path": environment
                .iter()
                .rev()
                .find(|(name, _)| name == "PYTHONPATH")
                .map(|(_, value)| value.as_str()),
            "environment": environment
                .iter()
                .filter(|(name, _)| name != "PYTHONPATH")
                .map(|(name, value)| (name.clone(), Value::from(value.as_str())))
                .collect::<serde_json::Map<String, Value>>(),
            "timeout_seconds": timeout_seconds,
            "allowed_executables": [executable],
            "denied_capabilities": ["host-home-read", "host-secret-environment", "network", "workspace-credential-read", "privileged-operation"],
        }));
    }
    // A virtual environment's pytest launcher: the read-only pytest profile's
    // own planner decides it, as for the same command on its own, so the step
    // runs exactly as `<launcher> <arguments>` would by itself.
    if let Program::Pytest {
        launcher,
        python_path,
    } = &run.program
    {
        let command: Vec<&str> = std::iter::once(launcher.as_str())
            .chain(run.arguments.iter().map(String::as_str))
            .collect();
        let mut input = json!({
            "read_only_workspace": true,
            "command": command,
            "workspace": workspace,
            "cwd": cwd,
            "search_path": search_path,
        });
        // The runner takes the import path as its own option and checks it
        // names a folder of the private copy, as for a Python run.
        if let Some(python_path) = python_path {
            input["python_path"] = Value::from(python_path.as_str());
        }
        return crate::windows_pytest::plan(&input);
    }
    // A script of the workspace: the same all-users Python on the private
    // copy, started on the path the planner read from the run's directory.
    if let Program::PythonScript {
        interpreter,
        runtime_arguments,
        script,
    } = &run.program
    {
        let executable = crate::windows_readonly::resolve_executable(interpreter, search_path)?;
        let mut command = vec![executable.to_string_lossy().into_owned()];
        command.extend(runtime_arguments.iter().cloned());
        command.push(script.clone());
        return Ok(json!({
            "profile_version": PROFILE,
            "backend": BACKEND,
            "backend_executable": backend,
            "workspace": workspace,
            "cwd": cwd,
            "executable": executable,
            "command": command,
            "python_path": Value::Null,
            "environment": serde_json::Map::<String, Value>::new(),
            "timeout_seconds": Value::Null,
            "allowed_executables": [executable],
            "denied_capabilities": ["host-home-read", "host-secret-environment", "network", "workspace-credential-read", "privileged-operation"],
        }));
    }
    // The standard library test runner: the same all-users Python on the
    // private copy, started as `-m unittest` with the run's own arguments.
    if let Program::PythonModule {
        interpreter,
        runtime_arguments,
        module,
    } = &run.program
    {
        let executable = crate::windows_readonly::resolve_executable(interpreter, search_path)?;
        let mut command = vec![executable.to_string_lossy().into_owned()];
        command.extend(runtime_arguments.iter().cloned());
        command.push("-m".to_owned());
        command.push(module.clone());
        command.extend(run.arguments.iter().cloned());
        return Ok(json!({
            "profile_version": PROFILE,
            "backend": BACKEND,
            "backend_executable": backend,
            "workspace": workspace,
            "cwd": cwd,
            "executable": executable,
            "command": command,
            "python_path": Value::Null,
            "environment": serde_json::Map::<String, Value>::new(),
            "timeout_seconds": Value::Null,
            "allowed_executables": [executable],
            "denied_capabilities": ["host-home-read", "host-secret-environment", "network", "workspace-credential-read", "privileged-operation"],
        }));
    }
    // The crate's own toolchain, on the private copy: the runner copies the
    // toolchain beside the snapshot and starts its `cargo.exe`.
    if let Program::Cargo { toolchain } = &run.program {
        let cargo = crate::windows_readonly::cargo::resolve(
            search_path,
            toolchain.as_deref(),
            &workspace,
            &cwd,
        )?;
        let mut command = vec![cargo.to_string_lossy().into_owned()];
        command.extend(run.arguments.iter().cloned());
        return Ok(json!({
            "profile_version": PROFILE,
            "backend": BACKEND,
            "backend_executable": backend,
            "workspace": workspace,
            "cwd": cwd,
            "executable": cargo,
            "command": command,
            "allowed_executables": [cargo],
            "denied_capabilities": ["host-home-read", "host-secret-environment", "network", "workspace-credential-read", "privileged-operation"],
        }));
    }
    let staged = dependencies(&workspace, &cwd)?;
    let named;
    let executable = match &run.program {
        // The Bun the command named by its home path runs only when it passes
        // the same checks as the one found on `PATH`.
        Program::Bun {
            runtime: Some(runtime),
            ..
        } => {
            named = crate::windows_node_test::bun_executable(
                runtime,
                canonical(root).as_deref().unwrap_or(root),
            )
            .ok_or_else(|| error(UNAVAILABLE, "The Bun runtime could not be resolved."))?;
            named.as_path()
        }
        Program::Bun { runtime: None, .. } => {
            bun.ok_or_else(|| error(UNAVAILABLE, "The Bun runtime could not be resolved."))?
        }
        Program::Node { .. } | Program::Shim { .. } => node.ok_or_else(node_unavailable)?,
        Program::Python { .. }
        | Program::PythonScript { .. }
        | Program::PythonModule { .. }
        | Program::Reader { .. }
        | Program::Cargo { .. }
        | Program::Pytest { .. } => return Err(unavailable()),
    };
    let (runtime, entry) = match &run.program {
        Program::Node {
            runtime_arguments,
            entry,
        } => {
            if runtime_arguments.len() > 1
                || !runtime_arguments
                    .iter()
                    .all(|argument| runtime_option(argument))
            {
                return Err(error(
                    INVALID,
                    "Protected runs require direct local-tool argv.",
                ));
            }
            (
                runtime_arguments.clone(),
                canonical(entry).ok_or_else(unavailable)?,
            )
        }
        Program::Shim { tool } => (Vec::new(), tool_entry(tool, &workspace, &cwd)?),
        // The runner launches a trusted `bun.exe` the same way, with the
        // staged entry and no Node options.
        Program::Bun { entry, .. } => (Vec::new(), canonical(entry).ok_or_else(unavailable)?),
        Program::Python { .. }
        | Program::PythonScript { .. }
        | Program::PythonModule { .. }
        | Program::Reader { .. }
        | Program::Cargo { .. }
        | Program::Pytest { .. } => return Err(unavailable()),
    };
    if staged_entry(
        &entry,
        &staged,
        cwd.strip_prefix(&workspace).unwrap_or(&cwd),
    )
    .is_none()
    {
        return Err(unavailable());
    }
    let mut command = vec![executable.to_string_lossy().into_owned()];
    command.extend(runtime);
    command.push(entry.to_string_lossy().replace('\\', "/"));
    command.extend(run.arguments.iter().cloned());
    Ok(json!({
        "profile_version": PROFILE,
        "backend": BACKEND,
        "backend_executable": backend,
        "workspace": workspace,
        "cwd": cwd,
        "executable": executable,
        "command": command,
        "allowed_executables": [executable],
        "denied_capabilities": ["host-home-read", "host-secret-environment", "network", "workspace-credential-read", "privileged-operation"],
    }))
}

/// The folder a read step runs from, in the form the plan's root has.
///
/// The check still canonicalizes both and refuses a folder outside the root,
/// but the step keeps the planned spelling. `canonical` drops the `\\?\`
/// prefix the root keeps, and the sink compares the step's folder with the
/// root, so a shortened folder would never sit inside the root there.
fn read_cwd(root: &Path, cwd: &Path) -> Result<PathBuf, RestrictedPytestError> {
    workspace_and_cwd(root, cwd)?;
    Ok(cwd.to_path_buf())
}

/// The file a run's `> file` writes, when its folder lies inside the root, or
/// when it is the scratch log the planner kept in the profile's temporary
/// folder (`home` locates that folder).
///
/// The sink checks the entry again before it writes, but a plan that names a
/// file elsewhere is refused here, as a read step's folder is.
fn redirect_file<'a>(
    root: &Path,
    run: &'a Run,
    home: Option<&str>,
) -> Result<Option<&'a Path>, RestrictedPytestError> {
    let Some(file) = run.redirect.as_deref() else {
        return Ok(None);
    };
    if run.scratch_log {
        return if is_scratch_target(file, home) {
            Ok(Some(file))
        } else {
            Err(error(
                INVALID,
                "Protected runs require a local command list.",
            ))
        };
    }
    let folder = file
        .parent()
        .ok_or_else(|| error(INVALID, "Protected runs require a local command list."))?;
    read_cwd(root, folder)?;
    Ok(Some(file))
}

fn link(link: Link) -> &'static str {
    match link {
        Link::First => "first",
        Link::And => "and",
        Link::Then => "then",
    }
}

fn stderr(stderr: Stderr) -> &'static str {
    match stderr {
        Stderr::Keep => "keep",
        Stderr::Merge => "merge",
        Stderr::Discard => "discard",
    }
}

fn plan(input: &Value) -> Result<Value, RestrictedPytestError> {
    let invalid = || error(INVALID, "Protected runs require a local command list.");
    let command = text(input, "text").ok_or_else(invalid)?;
    let workspace = text(input, "workspace").ok_or_else(invalid)?;
    let chain =
        split_with_hosts(command, Path::new(workspace), text(input, "home")).ok_or_else(invalid)?;
    let search_path = text(input, "search_path").unwrap_or_default();
    // Only a list with a Node or shim step needs Node on the path; a Bun or
    // Python list runs on a machine without it.
    let node = if chain.steps.iter().any(|step| {
        matches!(&step.action, Action::Run(run) if matches!(run.program, Program::Node { .. } | Program::Shim { .. }))
    }) {
        let found = first_on_path(&["node.exe".to_owned()], search_path)
            .ok_or_else(node_unavailable)?;
        Some(node_executable(&found)?)
    } else {
        None
    };
    // Only a list that runs a bare `bun` needs it on the path.
    let bun = chain
        .steps
        .iter()
        .any(|step| matches!(&step.action, Action::Run(run) if matches!(run.program, Program::Bun { runtime: None, .. })))
        .then(|| {
            first_on_path(&["bun.exe".to_owned()], search_path).and_then(|found| {
                crate::windows_node_test::bun_executable(&found, &canonical(&chain.root)?)
            })
        })
        .flatten();
    let backend: PathBuf = std::env::current_exe()
        .ok()
        .and_then(|path| canonical(&path))
        .ok_or_else(|| error(UNAVAILABLE, "The Guard runtime path is unavailable."))?;
    let mut steps = Vec::new();
    for step in &chain.steps {
        steps.push(match &step.action {
            Action::Enter {
                directory,
                announce,
            } => json!({
                "link": link(step.link),
                "kind": "enter",
                "directory": directory,
                "announce": announce,
            }),
            Action::Host(host) => json!({
                "link": link(step.link),
                "kind": "host",
                "program": host.program,
                "cwd": host.cwd,
                "arguments": host.words,
                "text": host.text,
                "stderr": stderr(host.stderr),
                "output": host.output.as_ref().map(crate::contained_wrapper_plan_op::encode_output),
            }),
            Action::Print { text } => json!({
                "link": link(step.link),
                "kind": "print",
                "text": text,
            }),
            Action::Fail { text, status } => json!({
                "link": link(step.link),
                "kind": "fail",
                "text": text,
                "status": status,
            }),
            Action::List { directory } => json!({
                "link": link(step.link),
                "kind": "list",
                "directory": directory,
            }),
            Action::SaveStatus => json!({
                "link": link(step.link),
                "kind": "save",
            }),
            Action::ExitSaved => json!({
                "link": link(step.link),
                "kind": "exit",
            }),
            // A reader list runs inside Guard itself, never as a program:
            // the runtime reads the workspace in place and prints the answer.
            Action::Run(Run {
                program: Program::Reader { stages },
                cwd,
                stderr: errors,
                output,
                ..
            }) => {
                let cwd = read_cwd(&chain.root, cwd)?;
                json!({
                    "link": link(step.link),
                    "kind": "read",
                    "stages": stages,
                    "cwd": cwd,
                    "stderr": stderr(*errors),
                    "output": output.as_ref().map(crate::contained_wrapper_plan_op::encode_output),
                })
            }
            Action::Remove {
                paths,
                recursive,
                force,
            } => json!({
                "link": link(step.link),
                "kind": "remove",
                "paths": paths,
                "recursive": recursive,
                "force": force,
            }),
            Action::Run(run) => json!({
                "link": link(step.link),
                "kind": "run",
                "plan": run_plan(run, &chain.root, &backend, node.as_deref(), bun.as_deref(), search_path)?,
                "stderr": stderr(run.stderr),
                "output": run.output.as_ref().map(crate::contained_wrapper_plan_op::encode_output),
                "redirect": redirect_file(&chain.root, run, text(input, "home"))?,
                "scratch_log": run.scratch_log,
            }),
        });
    }
    Ok(json!({ "root": chain.root, "steps": steps }))
}

/// Resident `prepare_workspace_contained` on Windows.
pub(crate) fn prepare(input: &Value) -> Value {
    match plan(input) {
        Ok(plan) => json!({ "value": plan }),
        Err(error) => json!({ "reason_code": error.reason_code, "message": error.message }),
    }
}

#[cfg(test)]
mod tests {
    use super::{read_cwd, redirect_file};
    use guard_command::pretool::windows_workspace::{Program, Run, Stderr};

    #[test]
    fn a_read_step_keeps_the_root_spelling_of_its_folder() {
        let base = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(base.path()).unwrap();
        assert!(root.to_string_lossy().starts_with(r"\\?\"), "{root:?}");
        let inner = root.join("src");
        std::fs::create_dir(&inner).unwrap();
        for cwd in [root.clone(), inner] {
            let planned = read_cwd(&root, &cwd).unwrap();
            assert_eq!(planned, cwd);
            assert!(planned.starts_with(&root), "{planned:?}");
        }
        let outside = tempfile::tempdir().unwrap();
        let outside = std::fs::canonicalize(outside.path()).unwrap();
        assert!(read_cwd(&root, &outside).is_err());
        assert!(read_cwd(&root, &root.join("missing")).is_err());
    }

    #[test]
    fn a_redirect_file_must_sit_inside_the_root() {
        let base = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(base.path()).unwrap();
        let run = |redirect: Option<std::path::PathBuf>| Run {
            cwd: root.clone(),
            program: Program::Shim {
                tool: "tsc".to_owned(),
            },
            arguments: Vec::new(),
            stderr: Stderr::Keep,
            output: None,
            redirect,
            scratch_log: false,
        };
        let inside = root.join("calc.log");
        assert_eq!(
            redirect_file(&root, &run(Some(inside.clone())), None).unwrap(),
            Some(inside.as_path())
        );
        assert_eq!(redirect_file(&root, &run(None), None).unwrap(), None);
        let outside = tempfile::tempdir().unwrap();
        let outside = std::fs::canonicalize(outside.path()).unwrap();
        assert!(redirect_file(&root, &run(Some(outside.join("calc.log"))), None).is_err());
        assert!(redirect_file(&root, &run(Some(root.join("missing/calc.log"))), None).is_err());
    }

    #[test]
    fn a_scratch_log_step_names_only_the_planned_temporary_file() {
        let base = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(base.path()).unwrap();
        let outside = tempfile::tempdir().unwrap();
        let outside = std::fs::canonicalize(outside.path()).unwrap();
        let run = |redirect: std::path::PathBuf| Run {
            cwd: root.clone(),
            program: Program::Shim {
                tool: "tsc".to_owned(),
            },
            arguments: Vec::new(),
            stderr: Stderr::Keep,
            output: None,
            redirect: Some(redirect),
            scratch_log: true,
        };
        // No home, or a home whose temporary folder is not TEMP, plans no
        // scratch log, so a step that claims one is refused wherever it points.
        let home = outside.to_str();
        for file in [
            outside.join("x.log"),
            root.join("x.log"),
            outside
                .join("AppData")
                .join("Local")
                .join("Temp")
                .join("x.log"),
        ] {
            assert!(redirect_file(&root, &run(file.clone()), None).is_err());
            assert!(redirect_file(&root, &run(file), home).is_err());
        }
    }
}
