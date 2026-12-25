//! Reading a hook whose edit result carries the whole earlier file.
//!
//! Qoder reports `Edit` and `Write` as Claude Code does, with the file as it
//! was in `tool_response.originalFile`. Neither host shows that copy to the
//! model and the review leaves it out, so an edit to a large file is not
//! refused for the size of the copy.

use std::time::Instant;

use super::{read_hook_input, read_hook_input_bounded, Input};
use crate::claude_hook_bridge_input::{fitted_edit, MAX_RAW_HOOK_INPUT_BYTES};

/// The hook input of `harness`, within the bridge's size limit when only the
/// unshown copy of an edited file put it over.
pub(super) fn read(harness: &str, deadline: Instant) -> Input {
    if harness != "qoder" {
        return read_hook_input(deadline);
    }
    match read_hook_input_bounded(deadline, MAX_RAW_HOOK_INPUT_BYTES) {
        Input::Read(raw) => Input::Read(fitted_edit(raw)),
        Input::Failed => Input::Failed,
    }
}
