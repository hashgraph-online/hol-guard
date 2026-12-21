//! Contained entry for Codex: only where the hook can put the call into
//! Guard's own box.
//!
//! Contained entry runs a command Guard could not prove, so it needs the box
//! that withholds credential files. Codex's own sandbox does not, and Guard's
//! sink cannot start inside it; a Codex older than 0.131 cannot apply the
//! rewrite at all. Such a call is marked before the daemon is asked, so it
//! gets the ordinary review, with Allow once and Always allow.

use std::time::Instant;

use super::{guard_home, launching_codex_applies, sandbox, text, SHELL_TOOLS};
use crate::codex_hook_bridge::{BridgeConfig, Prepared};
use crate::codex_hook_response::PRE_TOOL_USE;
use crate::pyjson;

/// Mark `prepared` when contained entry is on for Codex and this call cannot
/// reach Guard's sink.
pub(in crate::codex_hook_bridge) fn mark_unreachable_entry(
    config: &BridgeConfig,
    prepared: &mut Prepared,
    deadline: Instant,
) {
    if prepared.event_name != PRE_TOOL_USE {
        return;
    }
    let Some(guard_home) = guard_home(&config.state_path) else {
        return;
    };
    if !guard_command::contained_entry::enabled(Some(std::path::Path::new(&guard_home)), "codex") {
        return;
    }
    let Ok(payload) = pyjson::parse_mapping_lone_surrogates(&prepared.data) else {
        return;
    };
    let shell = text(&payload.value, "tool_name").is_some_and(|tool| SHELL_TOOLS.contains(&tool));
    // The transcript read comes first: the version probe starts a process.
    if !shell || (sandbox::unconfined(&payload.value) && launching_codex_applies(deadline)) {
        return;
    }
    mark(&mut prepared.data);
}

/// Append the mark as the object's last member, where it wins over a copy the
/// payload already carried.
fn mark(data: &mut String) {
    let Some(end) = data.rfind('}') else {
        return;
    };
    data.insert_str(
        end,
        &format!(
            ", \"{}\": true",
            guard_command::contained_entry::UNREACHABLE_FIELD
        ),
    );
}

#[cfg(test)]
#[path = "codex_hook_bridge_contain_entry_tests.rs"]
mod tests;
