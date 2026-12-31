//! The Bun launches of the Windows read-only backend.

use super::{Launch, NodeBuild};
use guard_command::restricted_command::RestrictedPytestError;
use std::ffi::OsString;
use std::path::Path;
use std::time::Duration;

/// A launch that names `bun.exe`, which the Node launcher would refuse.
///
/// A node-test run passes Bun's own subcommand and test files through. A
/// workspace-contained run names a JavaScript entry the snapshot has to hold,
/// so that entry is staged exactly as a Node entry is, and Bun takes no Node
/// symlink options. Both stage the install; neither publishes outputs.
/// `None` leaves every other launch to the Node launcher, and a `bun.exe`
/// the planners would not have chosen is refused.
pub(super) fn launch(
    profile: Option<&str>,
    executable: &str,
    arguments: &[String],
    workspace: &Path,
    cwd: &Path,
    timeout: u64,
) -> Result<Option<Launch>, RestrictedPytestError> {
    let invalid = || super::error(super::INVALID, "Invalid protected evaluation launch.");
    let named = Path::new(executable)
        .file_name()
        .is_some_and(|name| name.eq_ignore_ascii_case("bun.exe"));
    let test = profile == Some(crate::windows_node_test::NODE_TEST_PROFILE);
    let contained = profile == Some(crate::windows_workspace::PROFILE);
    if !named || !(test || contained) {
        return Ok(None);
    }
    let executable = crate::windows_node_test::bun_executable(Path::new(executable), workspace)
        .ok_or_else(invalid)?;
    let dependencies = crate::windows_node_build::dependencies(workspace, cwd)?;
    let arguments = if contained {
        let (entry, tail) = arguments.split_first().ok_or_else(invalid)?;
        let relative_cwd = cwd.strip_prefix(workspace).map_err(|_| invalid())?;
        let entry =
            crate::windows_node_build::staged_entry(Path::new(entry), &dependencies, relative_cwd)
                .ok_or_else(invalid)?;
        std::iter::once(entry.into_os_string())
            .chain(tail.iter().map(OsString::from))
            .collect()
    } else {
        arguments.iter().map(OsString::from).collect()
    };
    Ok(Some(Launch {
        workspace: workspace.to_path_buf(),
        cwd: cwd.to_path_buf(),
        timeout: Duration::from_secs(timeout),
        executable,
        arguments,
        node: true,
        build: Some(NodeBuild {
            dependencies,
            outputs: Vec::new(),
        }),
        environment: None,
        environment_binaries: None,
        environment_interpreter: None,
        outside_environment: None,
        workspace_writes: contained,
        python_path: None,
        settings: Vec::new(),
        cargo: None,
        go: None,
        python: None,
    }))
}
