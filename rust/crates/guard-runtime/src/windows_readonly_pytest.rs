//! The pytest launch the Windows read-only runner reads back from a plan.
use super::{canonical, invalid, Launch};
use guard_command::restricted_command::RestrictedPytestError;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::time::Duration;

pub(super) fn launch(
    workspace: PathBuf,
    cwd: PathBuf,
    timeout: u64,
    executable: &str,
    rest: &[String],
    python_path: Option<PathBuf>,
) -> Result<Launch, RestrictedPytestError> {
    let relative_cwd = cwd.strip_prefix(&workspace).map_err(|_| invalid())?;
    if let Some(folder) = &python_path {
        super::import_folder::require_copied(&workspace, &cwd, folder)?;
    }
    // The interpreter is the environment's own copy inside the snapshot,
    // so the run keeps that environment's prefix, `site-packages` and
    // `.pth` processing; the plan named it relative to the workspace. An
    // environment outside the workspace is named by its live path and
    // copied beside the snapshot, under `STAGED_ENVIRONMENT`.
    let (environment, live_environment, interpreter, outside) =
        match crate::windows_pytest::staged_interpreter(Path::new(executable)) {
            Some((environment, interpreter)) => {
                let live = workspace.join(&environment);
                (Some(environment), live, interpreter, None)
            }
            None => {
                let (live, interpreter) =
                    crate::windows_pytest::outside_interpreter(Path::new(executable))
                        .ok_or_else(invalid)?;
                let live = canonical(&live).ok_or_else(invalid)?;
                if live.starts_with(&workspace) || workspace.starts_with(&live) {
                    return Err(invalid());
                }
                let staged = Path::new("..")
                    .join(guard_contained_process::STAGED_ENVIRONMENT)
                    .join(interpreter);
                (None, live.clone(), staged, Some(live))
            }
        };
    let binaries = crate::windows_pytest::relative_from(
        relative_cwd,
        interpreter.parent().ok_or_else(invalid)?,
    );
    // A Windows environment's `python.exe` is a launcher that starts the
    // base interpreter as a child process, which the container refuses
    // (`Unable to create process`, exit 101). The run starts that base
    // interpreter directly, an installation the planner already
    // accepted, and names the environment's own `python.exe` in
    // `__PYVENV_LAUNCHER__` exactly as the launcher would, so the run
    // keeps the environment's prefix and `site-packages`.
    let base = crate::windows_pytest::base_interpreter(&live_environment, &workspace)
        .map_err(|_| invalid())?;
    let environment_interpreter = crate::windows_pytest::relative_from(relative_cwd, &interpreter);
    Ok(Launch {
        python: super::python::PythonLaunch::of(&base, &workspace, rest, Some(&live_environment))?,
        workspace,
        cwd,
        timeout: Duration::from_secs(timeout),
        executable: base,
        arguments: rest.iter().map(OsString::from).collect(),
        node: false,
        build: None,
        environment,
        outside_environment: outside,
        environment_binaries: Some(binaries),
        environment_interpreter: Some(environment_interpreter),
        workspace_writes: false,
        python_path,
        settings: Vec::new(),
        cargo: None,
        go: None,
    })
}
