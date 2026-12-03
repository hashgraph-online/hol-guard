//! The pytest launch the Windows read-only runner reads back from a plan.
use super::{invalid, Launch};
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
) -> Result<Launch, RestrictedPytestError> {
    // The interpreter is the environment's own copy inside the snapshot,
    // so the run keeps that environment's prefix, `site-packages` and
    // `.pth` processing; the plan named it relative to the workspace.
    let (environment, interpreter) =
        crate::windows_pytest::staged_interpreter(Path::new(executable)).ok_or_else(invalid)?;
    let relative_cwd = cwd.strip_prefix(&workspace).map_err(|_| invalid())?;
    let binaries = crate::windows_pytest::relative_from(
        relative_cwd,
        interpreter.parent().ok_or_else(invalid)?,
    );
    // A Windows environment's `python.exe` is a launcher that starts the
    // base interpreter as a child process, which the container refuses
    // (`Unable to create process`, exit 101). The run starts that base
    // interpreter directly, an all-users install the planner already
    // required, and names the environment's own `python.exe` in
    // `__PYVENV_LAUNCHER__` exactly as the launcher would, so the run
    // keeps the environment's prefix and `site-packages`.
    let base = crate::windows_pytest::base_interpreter(&workspace.join(&environment))
        .map_err(|_| invalid())?;
    let environment_interpreter = crate::windows_pytest::relative_from(relative_cwd, &interpreter);
    Ok(Launch {
        workspace,
        cwd,
        timeout: Duration::from_secs(timeout),
        executable: base,
        arguments: rest.iter().map(OsString::from).collect(),
        node: false,
        build: None,
        environment: Some(environment),
        environment_binaries: Some(binaries),
        environment_interpreter: Some(environment_interpreter),
        workspace_writes: false,
    })
}
