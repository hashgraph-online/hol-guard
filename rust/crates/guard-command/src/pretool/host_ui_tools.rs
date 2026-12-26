//! Host UI tools come from the harness profiles built into Guard
//! (`harness-profile.v1`, `hostUiTools`). A profile names the in-process
//! servers a harness runs and the tools on each that only show, read or
//! label the harness's own state. Guard reads these lists only from the
//! profiles compiled into it: no file on disk, setting or extension can add
//! a tool. A profile that fails to parse or to pass its bounds admits
//! nothing, so a bad edit fails closed into the ordinary MCP review.

#[cfg(test)]
use guard_contracts::HarnessProfileV1;

#[cfg(test)]
const CLAUDE_CODE: &str = include_str!("../harness_profiles/claude-code.v1.json");

/// The profile in `text` when it parses, passes its bounds and names
/// `harness`.
#[cfg(test)]
pub(super) fn parse(text: &str, harness: &str) -> Option<HarnessProfileV1> {
    crate::harness_profile_set::parse(text, harness)
}

/// The tool's declared name when `harness`'s built-in profile lists `tool`
/// on the in-process `server`.
pub(super) fn declared(harness: &str, server: &str, tool: &str) -> Option<&'static str> {
    crate::harness_profile_set::profile(harness)?
        .host_ui_tools
        .iter()
        .find(|listed| listed.server == server)?
        .tools
        .iter()
        .find(|listed| listed.as_str() == tool)
        .map(String::as_str)
}

#[cfg(test)]
#[path = "host_ui_tools_tests.rs"]
mod tests;
