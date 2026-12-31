//! Python steps of the Windows workspace sandbox: an inline program, a
//! workspace script and the standard library test runner. Each starts the
//! same Python on the run's private copy of the root, with no network, no
//! host home and no credential files; the runner copies the changes back. It
//! starts an all-users Python in place and a per-user one from a copy.
use crate::windows_readonly::{resolve_executable, BACKEND};
use crate::windows_workspace::PROFILE;
use guard_command::pretool::windows_workspace::{read_only_script, Chain, Program, Run};
use guard_command::restricted_command::RestrictedPytestError;
use serde_json::{json, Map, Value};
use std::path::Path;

/// The plan for a Python step, or `None` when the run is not one. A script that
/// only reads between Git steps starts in the read-only sandbox, as on its own.
pub(crate) fn plan(
    run: &Run,
    chain: &Chain,
    workspace: &Path,
    cwd: &Path,
    backend: &Path,
    search_path: &str,
) -> Option<Result<Value, RestrictedPytestError>> {
    let (interpreter, runtime_arguments, tail, python_path, environment, timeout_seconds) =
        match &run.program {
            Program::Python {
                interpreter,
                runtime_arguments,
                source,
                environment,
                timeout_seconds,
            } => (
                interpreter,
                runtime_arguments,
                vec!["-c".to_owned(), source.clone()],
                // The runner takes the import path as its own option, never
                // from the caller's settings, and checks it names a folder of
                // the copy. The last assignment wins, as in the shell.
                environment
                    .iter()
                    .rev()
                    .find(|(name, _)| name == "PYTHONPATH")
                    .map(|(_, value)| Value::from(value.as_str()))
                    .unwrap_or(Value::Null),
                environment
                    .iter()
                    .filter(|(name, _)| name != "PYTHONPATH")
                    .map(|(name, value)| (name.clone(), Value::from(value.as_str())))
                    .collect::<Map<String, Value>>(),
                json!(timeout_seconds),
            ),
            // A script of the workspace, on the path the planner read from
            // the run's directory.
            Program::PythonScript {
                interpreter,
                runtime_arguments,
                script,
                python_path,
            } => (
                interpreter,
                runtime_arguments,
                std::iter::once(script.clone())
                    .chain(run.arguments.iter().cloned())
                    .collect(),
                json!(python_path),
                Map::new(),
                Value::Null,
            ),
            // The standard library test runner, with the run's own arguments.
            Program::PythonModule {
                interpreter,
                runtime_arguments,
                module,
            } => (
                interpreter,
                runtime_arguments,
                std::iter::once("-m".to_owned())
                    .chain(std::iter::once(module.clone()))
                    .chain(run.arguments.iter().cloned())
                    .collect(),
                Value::Null,
                Map::new(),
                Value::Null,
            ),
            _ => return None,
        };
    let profile = if read_only_script(chain).is_some_and(|script| std::ptr::eq(script, run)) {
        crate::windows_readonly::PROFILE
    } else {
        PROFILE
    };
    Some(resolve_executable(interpreter, search_path, workspace).map(|executable| {
        let mut command = vec![executable.to_string_lossy().into_owned()];
        command.extend(runtime_arguments.iter().cloned());
        command.extend(tail);
        json!({
            "profile_version": profile,
            "backend": BACKEND,
            "backend_executable": backend,
            "workspace": workspace,
            "cwd": cwd,
            "executable": executable,
            "command": command,
            "python_path": python_path,
            "environment": environment,
            "timeout_seconds": timeout_seconds,
            "allowed_executables": [executable],
            "denied_capabilities": ["host-home-read", "host-secret-environment", "network", "workspace-credential-read", "privileged-operation"],
        })
    }))
}
