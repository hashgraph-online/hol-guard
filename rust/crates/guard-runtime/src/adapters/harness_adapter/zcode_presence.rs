//! Signals that ZCode is present on this machine even when its `zcode`
//! command is not on PATH.

use std::path::Path;

use super::Ctx;

const BUNDLE_IDENTIFIER: &str = "dev.zcode.app";
/// z.ai process identity hints, read only as a presence signal.
pub(super) const ENV_HINTS: [&str; 8] = [
    "ZCODE_BASE_URL",
    "ZCODE_APP_VERSION",
    "ZCODE_ENV",
    "ZCODE_RUNTIME_ENV",
    "ZCODE_PROCESS_LABEL",
    "ZCODE_RG_BINARY",
    "ZAI_OAUTH_ORIGIN",
    "ZAI_OAUTH_CLIENT_ID",
];

/// `__CFBundleIdentifier` or any z.ai runtime hint in the caller's process.
pub(super) fn runtime_signal(ctx: &Ctx) -> bool {
    ctx.env("__CFBundleIdentifier")
        .is_some_and(|bundle| bundle.trim() == BUNDLE_IDENTIFIER)
        || ENV_HINTS
            .iter()
            .any(|name| ctx.env(name).is_some_and(|value| !value.is_empty()))
}

/// Whether the ZCode Desktop app keeps its own state at `desktop_config`.
/// Desktop ships no `zcode` command but reads Guard's hooks from its
/// `config.json`, so a missing command alone must not report its live
/// configuration as left behind.
pub(super) fn desktop_present(ctx: &Ctx, desktop_config: &Path) -> bool {
    ctx.absolute(desktop_config).is_file()
}
