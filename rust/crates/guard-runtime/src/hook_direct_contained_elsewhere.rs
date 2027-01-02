//! Which calls the runtime's own sink runs where it has no Unix sandbox.
//!
//! On Windows it runs a list that is boxed whole in one private copy, and a
//! script that only reads the project, as the harness wrote it. Every other
//! list keeps Guard's Python sink, which steps it on the live folder.

use serde_json::{Map, Value};

/// The runtime executable, when it runs this call's sink itself.
#[cfg(windows)]
pub(crate) fn native_sink(
    response: &Value,
    original: &Map<String, Value>,
    workspace: &str,
    home: &str,
) -> Option<String> {
    if !crate::contained_workspace_sink::runs(response, original, workspace, home)
        || guard_command::contained_entry::runtime_sink_off(
            std::env::var_os(super::NATIVE_SINK_SWITCH).as_deref(),
        )
    {
        return None;
    }
    let executable = crate::windows_readonly::canonical(&std::env::current_exe().ok()?)?;
    executable.to_str().map(str::to_owned)
}

#[cfg(not(windows))]
pub(crate) fn native_sink(
    _response: &Value,
    _original: &Map<String, Value>,
    _workspace: &str,
    _home: &str,
) -> Option<String> {
    None
}

/// The sink command for a call handed over as the harness sent it. A call
/// with a directory of its own is not one the sink takes.
#[cfg(windows)]
pub(crate) fn unprojected_sink_command(
    response: &Value,
    original: &Map<String, Value>,
    workspace: &str,
    home_dir: &str,
    native: super::NativeSink,
) -> Option<Vec<String>> {
    let executable = native(response, original, workspace, home_dir)?;
    Some(vec![
        executable,
        crate::contained_workspace_sink::SINK_COMMAND.to_owned(),
    ])
}

#[cfg(not(any(unix, windows)))]
pub(crate) fn unprojected_sink_command(
    _response: &Value,
    _original: &Map<String, Value>,
    _workspace: &str,
    _home_dir: &str,
    _native: super::NativeSink,
) -> Option<Vec<String>> {
    None
}
