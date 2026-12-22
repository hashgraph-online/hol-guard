//! The harness names the resident answers and the hook event names it
//! recognises, shared by the direct-hook modules.

/// The harnesses whose allow the daemon returns as the edge rendered it.
/// The bounded bridge harnesses after Cursor have no harness-specific step
/// on the daemon path for the hooks answered here; the `pi` module defers
/// the Oh My Pi steps the resident cannot repeat.
pub(crate) const DIRECT_HARNESSES: [&str; 15] = [
    "codex",
    CLAUDE_CODE,
    CURSOR,
    "copilot",
    "kimi",
    "devin",
    ZCODE,
    "openclaw",
    "hermes",
    "cline",
    "opencode",
    GROK,
    "pi",
    "omp",
    QODER,
];
pub(super) const EVENT_NAME_FIELDS: [&str; 6] = [
    "event",
    "eventName",
    "hook_event_name",
    "hookEventName",
    "hook_name",
    "hookName",
];
pub(super) const PRE_TOOL_USE: &str = "PreToolUse";
pub(super) const POST_TOOL_USE: &str = "PostToolUse";
pub(super) const USER_PROMPT_SUBMIT: &str = "UserPromptSubmit";
pub(super) const CLAUDE_CODE: &str = "claude-code";
pub(super) const CURSOR: &str = "cursor";
pub(super) const ZCODE: &str = "zcode";
pub(super) const GROK: &str = "grok";
pub(super) const QODER: &str = "qoder";
pub(super) const OPENCODE: &str = "opencode";
pub(super) const USER_PROMPT_EVENT_NAMES: [&str; 3] =
    ["prompt", "userpromptsubmit", "userpromptsubmitted"];
pub(super) const PRE_TOOL_EVENT_NAMES: [&str; 7] = [
    "pretool",
    "pretooluse",
    "pretoolcall",
    "beforeshellexecution",
    "beforereadfile",
    "beforewritefile",
    "beforemcpexecution",
];
pub(super) const POST_TOOL_EVENT_NAMES: [&str; 7] = [
    "posttool",
    "posttooluse",
    "posttoolcall",
    "aftershellexecution",
    "afterreadfile",
    "afterwritefile",
    "aftermcpexecution",
];
