//! The Bun launch of the Windows read-only backend's node-test profile.

use super::{Launch, NodeBuild};
use guard_command::restricted_command::RestrictedPytestError;
use std::ffi::OsString;
use std::path::Path;
use std::time::Duration;

/// A Bun test run names `bun.exe` itself, with Bun's own subcommand and test
/// files after it: there is no Node entry to stage and Bun takes no Node
/// symlink options. It stages the install the same way a Node run does and
/// publishes nothing. `None` leaves every other launch to the Node launcher;
/// a `bun.exe` the node-test planner would not have chosen is refused.
pub(super) fn launch(
    profile: Option<&str>,
    executable: &str,
    arguments: &[String],
    workspace: &Path,
    cwd: &Path,
    timeout: u64,
) -> Result<Option<Launch>, RestrictedPytestError> {
    let named = Path::new(executable)
        .file_name()
        .is_some_and(|name| name.eq_ignore_ascii_case("bun.exe"));
    if profile != Some(crate::windows_node_test::NODE_TEST_PROFILE) || !named {
        return Ok(None);
    }
    let executable = crate::windows_node_test::bun_executable(Path::new(executable), workspace)
        .ok_or_else(|| super::error(super::INVALID, "Invalid protected evaluation launch."))?;
    let dependencies = crate::windows_node_build::dependencies(workspace, cwd)?;
    Ok(Some(Launch {
        workspace: workspace.to_path_buf(),
        cwd: cwd.to_path_buf(),
        timeout: Duration::from_secs(timeout),
        executable,
        arguments: arguments.iter().map(OsString::from).collect(),
        node: true,
        build: Some(NodeBuild {
            dependencies,
            outputs: Vec::new(),
        }),
        environment: None,
        environment_binaries: None,
        workspace_writes: false,
    }))
}
