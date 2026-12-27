//! BP-T163: the browser intent a reviewed hook browser call files with its
//! approval row, as the relay files it (`mcp_relay_decide_ask_row.rs`), so
//! the card shows the browser review and the queue groups it with the same
//! call made through the relay.
//!
//! Only a row bound to its exact-action token files the intent: the token
//! keeps the saved decision bound to the exact call, while a row without one
//! would let the intent pick the browser match key of a relay approval.

use guard_command::browser_cli_driver::{cli_browser_call, CliDriver};
use guard_command::browser_first_party_drivers::first_party_profile_mode;
use guard_command::browser_hook_mcp::hook_browser_mcp_call;
use guard_command::mcp_decision::build_mcp_server_identity;
use guard_command::mcp_tool_risk::evaluate_tool_risk;
use guard_contracts::{BrowserMcpArtifactV1, BrowserProfileModeV1};
use serde_json::{Map, Value};
use std::path::Path;

/// The launch-command stand-in a hook-routed server's identity is built from.
const HOOK_SERVER_PREFIX: &str = "hook-mcp:";
/// The risk that keeps a call to a browser that may be the user's own to `session-site` grants.
const SHARED_PROFILE_RISK: &str = "browser_shared_profile";
/// The hook event a payload that names none is read as.
const DEFAULT_EVENT: &str = "PreToolUse";
/// The harness whose hook names a server by the package its launch runs (`browser_hook_mcp.rs`).
const PACKAGE_NAMED_HOOK: &str = "cursor";
/// Domain prefix of a hook call's session reference digest.
const HOOK_SESSION_DOMAIN: &str = "hol-guard.browser-hook-session-ref.v1:";

/// The normalized intent, with its risk categories, for a browser MCP call;
/// `None` for any other call or one the normalizer does not recognize.
///
/// BP-T065: the intent is scoped as the relay scopes it (`scope_intent`), with
/// the driver's identity under `guard_home` and the call's target origin, so
/// the card's site grant can bind a hook-routed review to its driver and site.
///
/// A hook names no launch command, so the profile comes from the launch the
/// harness's own MCP configuration declares for the server, read as the
/// routine lift reads it (`policy_enforcement::hook_launch_args`), with the
/// session directory and user home in `launch`. A launch of the matched
/// driver's package is read as the relay reads its launch: its flags name the
/// profile, and only a shared or remote-debugging one carries the
/// shared-profile risk. When the hook finds no such launch, Guard cannot tell
/// whether the server drives a fresh browser or attaches to the user's own, so
/// the call carries the shared-profile risk and only a `session-site` grant
/// may cover it, bound to the harness session.
pub(crate) fn browser_intent(
    harness: &str,
    payload: &Map<String, Value>,
    guard_home: &str,
    launch: HookLaunch<'_>,
) -> Option<Value> {
    // The launch of a command-line driver is remembered under this Guard home.
    let _guard_home = guard_command::browser_guard_origin::scope_call_guard_home(Some(guard_home));
    let whole = Value::Object(payload.clone());
    let mut call = hook_browser_mcp_call(harness, &whole)?;
    // A product browser's step names no site. The product's own list of tabs does.
    crate::browser_leak::hook::name_page(harness, &whole, &mut call.artifact, &mut call.arguments);
    let categories = evaluate_tool_risk(&call.artifact, &call.arguments).ok()?;
    let Value::Object(arguments) = &call.arguments else {
        return None;
    };
    let mut intent = crate::mcp_proxy_projection::browser_intent(call.artifact, arguments)?;
    let launched = launch_profile(harness, payload, launch);
    if let (Some(command), Value::Object(fields)) = (cli_browser_call(&whole), &mut intent) {
        fields.insert(
            "mcp_server_identity_hash".to_owned(),
            Value::String(command_identity_hash(harness, command.driver, launched)),
        );
    }
    with_hook_server_identity(&mut intent, harness);
    let hash = crate::browser_grant_scope::driver_identity_hash(Path::new(guard_home), &intent);
    let mut intent = crate::browser_grant_scope::scoped_intent(
        &intent,
        hash.as_deref(),
        arguments,
        harness,
        None,
    );
    crate::browser_site_upload::mark(&mut intent, arguments, launch.workspace.map(Path::new));
    let mut categories = categories;
    if let Value::Object(fields) = &mut intent {
        if let Some(mode) = launched.filter(|mode| *mode != BrowserProfileModeV1::Unknown) {
            if let Ok(Value::String(mode)) = serde_json::to_value(mode) {
                fields.insert("profile_mode".to_owned(), Value::String(mode));
            }
        }
        let unshared_launch = matches!(
            fields.get("profile_mode").and_then(Value::as_str),
            Some("isolated" | "dedicated")
        ) || launched == Some(BrowserProfileModeV1::Unknown);
        if !unshared_launch && !categories.iter().any(|risk| risk == SHARED_PROFILE_RISK) {
            categories.push(SHARED_PROFILE_RISK.to_owned());
        }
        match session_ref_digest(harness, payload) {
            Some(digest) => fields.insert("session_ref_digest".to_owned(), Value::String(digest)),
            None => fields.remove("session_ref_digest"),
        };
        fields.insert(
            "risk_categories".to_owned(),
            Value::Array(categories.into_iter().map(Value::String).collect()),
        );
    }
    crate::browser_own_gate::file_gate(Path::new(guard_home), harness, &mut intent);
    let names = launch_env_names(harness, payload, launch);
    crate::browser_own_gate::file_skips_prompt(&mut intent, names.iter().map(String::as_str));
    Some(intent)
}

/// Where the hook looks for the launch of the server a browser call names: the session
/// directory and the user home the hook reports. Either may be unknown; the lookup then keeps
/// the call to the shared-profile risk.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct HookLaunch<'a> {
    pub(crate) workspace: Option<&'a str>,
    pub(crate) home_dir: Option<&'a str>,
}

/// The names of the variables the declared launch gives its server.
fn launch_env_names(
    harness: &str,
    payload: &Map<String, Value>,
    launch: HookLaunch<'_>,
) -> Vec<String> {
    crate::policy_enforcement::hook_launch_env_names(
        &Value::Object(payload.clone()),
        harness,
        payload
            .get("hook_event_name")
            .and_then(Value::as_str)
            .unwrap_or(DEFAULT_EVENT),
        launch.workspace.filter(|cwd| !cwd.is_empty()),
        launch.home_dir.filter(|home| !home.is_empty()),
    )
}

/// The browser profile the declared launch's arguments name, as the relay reads them; `None`
/// when the hook finds no launch it can tie to the matched driver profile.
fn launch_profile(
    harness: &str,
    payload: &Map<String, Value>,
    launch: HookLaunch<'_>,
) -> Option<BrowserProfileModeV1> {
    let event = payload
        .get("hook_event_name")
        .and_then(Value::as_str)
        .unwrap_or(DEFAULT_EVENT);
    let args = crate::policy_enforcement::hook_launch_args(
        &Value::Object(payload.clone()),
        harness,
        event,
        launch.workspace.filter(|cwd| !cwd.is_empty()),
        launch.home_dir.filter(|home| !home.is_empty()),
    )?;
    Some(first_party_profile_mode(args.iter().map(String::as_str)))
}

/// The digest of the harness session a hook call runs in, which a `session-site` grant names.
/// `None` when the payload names no session.
pub(crate) fn session_ref_digest(harness: &str, payload: &Map<String, Value>) -> Option<String> {
    let session = crate::mcp_tool_policy_provider::hook::session_id_of(harness, payload)?;
    let session = session.trim();
    if session.is_empty() {
        return None;
    }
    let named = format!("{HOOK_SESSION_DOMAIN}{harness}:{session}");
    Some(guard_policy_snapshot::digest_bytes(named.as_bytes()))
}

/// The hook names no launch command, so a hook-routed server has no config identity. It is named
/// by the harness and the server name the harness gives it, as an observed connector is, so a
/// site grant filed from a hook review binds to that harness's server of that name. A server the
/// call already names an identity for keeps it.
fn with_hook_server_identity(intent: &mut Value, harness: &str) {
    let Some(fields) = intent.as_object_mut() else {
        return;
    };
    if fields
        .get("mcp_server_identity_hash")
        .and_then(Value::as_str)
        .is_some_and(|hash| !hash.trim().is_empty())
    {
        return;
    }
    let Some(server) = fields
        .get("mcp_server_name")
        .and_then(Value::as_str)
        .filter(|server| !server.trim().is_empty())
    else {
        return;
    };
    let hash = hook_server_identity_hash(harness, server);
    fields.insert("mcp_server_identity_hash".to_owned(), Value::String(hash));
}

/// The server identity a hook files a browser call under. A hook sees the
/// server name but not its launch, so the identity is the name alone.
pub(crate) fn hook_server_identity_hash(harness: &str, server: &str) -> String {
    let command = format!("{HOOK_SERVER_PREFIX}{harness}:{server}");
    build_mcp_server_identity("", &command, &[], "hook", None, &[]).identity_hash
}

/// The server identity a command-line driver's calls are filed under. It names the kind of
/// browser as well as the tool: the tool starts both a fresh browser and the person's own, and an
/// allow for a site in the first must not cover the second.
fn command_identity_hash(
    harness: &str,
    driver: CliDriver,
    launched: Option<BrowserProfileModeV1>,
) -> String {
    let browser = match launched {
        Some(BrowserProfileModeV1::Isolated | BrowserProfileModeV1::Dedicated) => "started",
        Some(BrowserProfileModeV1::Shared | BrowserProfileModeV1::RemoteDebugging) => "own",
        Some(BrowserProfileModeV1::Unknown) | None => "unknown",
    };
    hook_server_identity_hash(harness, &format!("cli:{}:{browser}", driver.program()))
}

/// `filed` as the hook of `harness` files the same call: the hook identity of
/// its server, and no schema hash, since a hook sees no catalog. `None` when
/// the call names no server, or already carries the hook identity.
pub(crate) fn as_hook_filed(filed: &Value, harness: &str) -> Option<Value> {
    let server = filed.get("mcp_server_name").and_then(Value::as_str)?;
    if harness.trim().is_empty() || server.trim().is_empty() {
        return None;
    }
    let hash = hook_server_identity_hash(harness, server);
    if filed
        .get("mcp_server_identity_hash")
        .and_then(Value::as_str)
        == Some(hash.as_str())
    {
        return None;
    }
    let mut hooked = filed.clone();
    let fields = hooked.as_object_mut()?;
    fields.insert("mcp_server_identity_hash".to_owned(), Value::String(hash));
    fields.remove("mcp_schema_hash");
    Some(hooked)
}

/// [`as_hook_filed`] for a call the relay made to the server `artifact` names.
///
/// Cursor names no server to its hook, so the hook names it by the package its launch runs
/// (`cursor_hook_server`), while the relay names it by its configuration key. The hook form of a
/// Cursor call therefore takes the package of the relay's own launch, so the relay finds the
/// grants and the session handoff the hook filed for that server. A launch that runs no package
/// keeps the configured name: the hook files no browser call for it.
pub(crate) fn as_hook_filed_from(
    filed: &Value,
    harness: &str,
    artifact: &BrowserMcpArtifactV1,
) -> Option<Value> {
    let package = (harness == PACKAGE_NAMED_HOOK)
        .then(|| artifact.metadata.get("mcp_server_identity"))
        .flatten()
        .and_then(|identity| identity.get("package_name"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|package| !package.is_empty());
    let Some(package) = package else {
        return as_hook_filed(filed, harness);
    };
    let mut renamed = filed.clone();
    renamed.as_object_mut()?.insert(
        "mcp_server_name".to_owned(),
        Value::String(package.to_owned()),
    );
    as_hook_filed(&renamed, harness)
}

/// The intent a review's row files: [`browser_intent`] with a reference to the request the person
/// last gave this session (BPN-T081).
pub(crate) fn filed_intent(
    harness: &str,
    payload: &Map<String, Value>,
    guard_home: &str,
    launch: HookLaunch<'_>,
) -> Option<Value> {
    let mut intent = browser_intent(harness, payload, guard_home, launch)?;
    crate::browser_user_request::file(Path::new(guard_home), harness, payload, &mut intent);
    Some(intent)
}

/// The row's `risk_signals`: for a provider-caused review, the provider signals the hook's
/// floor held for this call, so the row names the provider as a relayed row does and allowing it
/// counts as an allow-through of that provider's reason. Empty for every other review.
pub(crate) fn review_signals(
    harness: &str,
    payload: &Map<String, Value>,
    result: &Map<String, Value>,
) -> Vec<String> {
    use crate::mcp_tool_policy_provider::{hook, PROVIDER_REVIEW_SOURCE};
    if result.get("reason_code").and_then(Value::as_str) != Some(PROVIDER_REVIEW_SOURCE) {
        return Vec::new();
    }
    hook::held_signals(
        hook::session_id_of(harness, payload).as_deref(),
        hook::call_id_of(payload).as_deref(),
    )
}

#[cfg(test)]
#[path = "hook_direct_review_browser_tests.rs"]
mod tests;
