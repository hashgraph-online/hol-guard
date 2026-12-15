//! Host UI tools come from the harness profiles built into Guard
//! (`harness-profile.v1`, `hostUiTools`). A profile names the in-process
//! servers a harness runs and the tools on each that only show, read or
//! label the harness's own state. Guard reads these lists only from the
//! profiles compiled into it: no file on disk, setting or extension can add
//! a tool. A profile that fails to parse or to pass its bounds admits
//! nothing, so a bad edit fails closed into the ordinary MCP review.

use guard_contracts::HarnessProfileV1;
use std::sync::OnceLock;

const CLAUDE_CODE: &str = include_str!("../harness_profiles/claude-code.v1.json");

fn profile(harness: &str) -> Option<&'static HarnessProfileV1> {
    static CLAUDE: OnceLock<Option<HarnessProfileV1>> = OnceLock::new();
    match harness {
        "claude-code" => CLAUDE
            .get_or_init(|| parse(CLAUDE_CODE, "claude-code"))
            .as_ref(),
        _ => None,
    }
}

/// The profile in `text` when it parses, passes its bounds and names
/// `harness`.
pub(super) fn parse(text: &str, harness: &str) -> Option<HarnessProfileV1> {
    let profile: HarnessProfileV1 = serde_json::from_str(text).ok()?;
    (profile.check().is_ok() && profile.harness == harness).then_some(profile)
}

/// The tool's declared name when `harness`'s built-in profile lists `tool`
/// on the in-process `server`.
pub(super) fn declared(harness: &str, server: &str, tool: &str) -> Option<&'static str> {
    profile(harness)?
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
