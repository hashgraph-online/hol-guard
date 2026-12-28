//! BP-T065: a browser call that names no page, on a server Guard's own relay wraps.
//!
//! A snapshot, a console read, a click or typing names no URL, so the hook cannot tell which site it
//! acts on and no site grant can cover it there (PRD 5.5). The relay can: it confirms the page the
//! driver has open (`mcp_relay_core_probe.rs`) and decides the call against that page, the user's
//! site grants and site blocks. When the relay sees the call, the hook leaves it to the relay
//! instead of asking first.
//!
//! The hook leaves a call to the relay only when all of these hold:
//! - it is the plain browser review a site grant may answer ([`super::site_selectors`]);
//! - the call is an inspection, a click or typing, with no target and a clean surface, and is
//!   routine apart from a shared profile;
//! - every launch the harness declares for the server is this runtime's own `mcp-relay`
//!   (`policy_enforcement_browser_launch.rs`), so the relay is on the call's path, and each relay
//!   decides with the Guard home whose grants the hook read;
//! - for a click or typing, a relay already decided a call of this harness session on this server
//!   (`relay_session_handoff::paired`). The settings alone are no proof: a harness not restarted
//!   since the install still runs the driver directly;
//! - for a read, that same proof, or a site grant the approval gate saved for the call's driver;
//! - under a shared profile, such as a
//!   remote-debugging attach, only a `session-site` grant may cover a call (PRD 5.5), so there must
//!   be one bound to this harness session.
//!
//! A call that types a saved browser secret (BPN-T074) is left to the relay the same way, with no
//! grant needed: only the relay knows whether the page is on the site the secret is bound to, and
//! it asks before the first use whatever grant covers the page.
//!
//! So is Guard's own tool that calls the person to the browser, once a relay that lists it has
//! answered this session: that relay answers the call, and no driver ever sees it.
//!
//! A task handed to the tool's own agent (BPN-T041a) is left to the relay on the same proof as a
//! click. Only the relay knows the page, so only its card can offer the answer for one site.
//!
//! Leaving a call to the relay grants nothing: the relay applies its full policy, so a page no
//! grant covers, or a site the user blocked, is still reviewed or blocked there.

use std::path::Path;

use guard_command::hook_responses::Object;
use rusqlite::{params, OptionalExtension};
use serde_json::{json, Map, Value};

use super::super::review_request::browser::{
    hook_server_identity_hash, session_ref_digest, HookLaunch,
};
use crate::browser_delegated_task::{delegates, DELEGATION_CATEGORY};
use crate::browser_fill::{self, hook_types_saved_secret};
use crate::browser_grant_eligibility::{grant_tier, surface_clean, GrantTier};
use crate::browser_turn::tool::hook_calls;
use crate::local_store_read::{open_read_only_cached, STORE_FILE_NAME};
use crate::mcp_tool_policy_grants::category_for;
use guard_command::browser_step_kind::HIGH_STAKES_STEP_CATEGORY;

/// The intent of a call that reads the open page.
const INSPECT_INTENT: &str = "browser.inspect";
/// The intent of a call that clicks or types on the open page.
const INTERACT_INTENT: &str = "browser.interact";
/// How an intent names a click on a sign-in button (`BrowserStepKindV1::SignIn`).
const SIGN_IN_STEP: &str = "sign_in";
/// The prefix every site grant selector of a driver starts with (`browser_site_grant.rs`).
const SELECTOR_PREFIX: &str = "browser-grant:v2:";
/// The hook event a payload that names none is read as.
const DEFAULT_EVENT: &str = "PreToolUse";
pub(crate) const RELAY_REASON_CODE: &str = "browser-relay-page-check";
const RELAY_REASON: &str =
    "Guard's relay checks the open page against your approvals before this browser call runs.";

/// Whether the relay, not the hook, decides this call. `intent` and `risks` are the scoped
/// intent and risk categories the hook files for it.
pub(crate) fn relay_decides(
    harness: &str,
    payload: &Map<String, Value>,
    guard_home: &str,
    launch: HookLaunch<'_>,
    intent: &Value,
    risks: &[String],
) -> bool {
    if relay_answers(harness, payload, Path::new(guard_home)) {
        return launch_relayed(harness, payload, guard_home, launch);
    }
    let home = Path::new(guard_home);
    if pageless_task(intent, risks) {
        return relay_seen(home, intent) && launch_relayed(harness, payload, guard_home, launch);
    }
    if sign_in_click(intent, risks) && browser_fill::any_signs_in(home) {
        return relay_seen(home, intent) && launch_relayed(harness, payload, guard_home, launch);
    }
    let Some((driver, tier)) = untargeted(intent, risks) else {
        return false;
    };
    let session = hex_text(intent, "session_ref_digest");
    let granted = |session| driver_granted(home, harness, driver, session);
    let covered = match tier {
        GrantTier::Routine => relay_seen(home, intent) || (reads(intent) && granted(None)),
        GrantTier::SharedSession => {
            session.is_some_and(|session| granted(Some(session)))
                && (reads(intent) || relay_seen(home, intent))
        }
        // `pageless_task` answered for these above.
        GrantTier::Delegated => false,
        // `untargeted` names no upload and no tool of a page.
        GrantTier::Upload | GrantTier::PageTool => false,
    };
    covered && launch_relayed(harness, payload, guard_home, launch)
}

/// Whether the call hands a task to the tool's own agent, names no page and carries no other risk
/// (BPN-T041a). Its surface is not asked here: the hook reads a task on an unknown page as off site,
/// and the relay reads it again against the open page.
fn pageless_task(intent: &Value, risks: &[String]) -> bool {
    let named = |key| non_blank(intent, key).is_some();
    intent.as_object().is_some_and(delegates)
        && !named("target_origin")
        && !named("target_url")
        && grant_tier(DELEGATION_CATEGORY, risks) == Some(GrantTier::Delegated)
}

/// Whether the call clicks a sign-in button, names no page and carries no other risk. Only the relay
/// knows whether Guard typed the password there; without that it asks as the hook does.
fn sign_in_click(intent: &Value, risks: &[String]) -> bool {
    let sign_in = intent.get("step_kind").and_then(Value::as_str) == Some(SIGN_IN_STEP);
    let (step, rest): (Vec<String>, Vec<String>) = risks
        .iter()
        .cloned()
        .partition(|risk| risk == HIGH_STAKES_STEP_CATEGORY);
    sign_in
        && !step.is_empty()
        && !reads(intent)
        && untargeted(intent, &rest).is_some_and(|(_, tier)| tier == GrantTier::Routine)
}

fn non_blank<'a>(intent: &'a Value, key: &str) -> Option<&'a str> {
    intent
        .get(key)
        .and_then(Value::as_str)
        .filter(|text| !text.trim().is_empty())
}

fn reads(intent: &Value) -> bool {
    intent.get("intent").and_then(Value::as_str) == Some(INSPECT_INTENT)
}

/// Whether a relay already decided a call of this harness session on this call's server.
fn relay_seen(guard_home: &Path, intent: &Value) -> bool {
    match (
        hex_text(intent, "session_ref_digest"),
        hex_text(intent, "mcp_server_identity_hash"),
    ) {
        (Some(session), Some(server)) => {
            crate::relay_session_handoff::paired(guard_home, session, server)
        }
        _ => false,
    }
}

/// The handoff for a browser call the policy allowed with no review, so the relay that decides the
/// same call pairs with this harness session. `None` once the session is paired.
pub(super) fn allowed_handoff(
    harness: &str,
    payload: &Map<String, Value>,
    guard_home: &str,
    launch: HookLaunch<'_>,
) -> Option<crate::relay_session_handoff::Handoff> {
    let intent = super::super::review_request::browser::browser_intent(
        harness, payload, guard_home, launch,
    )?;
    if relay_seen(Path::new(guard_home), &intent) {
        return None;
    }
    handoff(harness, payload, guard_home, launch, &intent)
}

/// Whether the call types a saved browser secret by its placeholder or calls the person to the
/// browser. Only the relay can do either, and it calls the person only for a browser it started:
/// with any other browser the driver would get the call, so the hook keeps its review.
pub(crate) fn relay_answers(
    harness: &str,
    payload: &Map<String, Value>,
    guard_home: &Path,
) -> bool {
    let whole = Value::Object(payload.clone());
    let Some(call) = guard_command::browser_hook_mcp::hook_browser_mcp_call(harness, &whole) else {
        return false;
    };
    hook_types_saved_secret(&call)
        || hook_calls(&call) && {
            let server = call.artifact.metadata.get("server_name");
            server
                .and_then(Value::as_str)
                .is_some_and(|server| calls_the_person(harness, payload, server, guard_home))
        }
}

/// Whether the relay of this session and `server` lists Guard's tool that calls the person.
fn calls_the_person(
    harness: &str,
    payload: &Map<String, Value>,
    server: &str,
    guard_home: &Path,
) -> bool {
    let Some(session) = session_ref_digest(harness, payload) else {
        return false;
    };
    let server = hook_server_identity_hash(harness, server);
    let Ok(Some(connection)) = open_read_only_cached(&guard_home.join(STORE_FILE_NAME)) else {
        return false;
    };
    let now = crate::browser_live::now_unix();
    crate::browser_live::turn::offered(&connection, &session, &server, now).unwrap_or(false)
}

/// Whether every launch the harness declares for the call's server is this runtime's own relay,
/// bound to `guard_home`.
pub(super) fn launch_relayed(
    harness: &str,
    payload: &Map<String, Value>,
    guard_home: &str,
    launch: HookLaunch<'_>,
) -> bool {
    let event = payload
        .get("hook_event_name")
        .and_then(Value::as_str)
        .unwrap_or(DEFAULT_EVENT);
    crate::policy_enforcement::hook_launch_relayed(
        &Value::Object(payload.clone()),
        harness,
        event,
        launch.workspace.filter(|cwd| !cwd.is_empty()),
        launch.home_dir.filter(|home| !home.is_empty()),
        Path::new(guard_home),
    )
}

/// BP-T087: the handoff a site grant that allows this call records for the relay, so the relay
/// can try the grant bound to the harness session the hook read (`relay_session_handoff.rs`).
/// `None` when the call names no harness session or the launch is not Guard's own relay.
pub(crate) fn handoff(
    harness: &str,
    payload: &Map<String, Value>,
    guard_home: &str,
    launch: HookLaunch<'_>,
    intent: &Value,
) -> Option<crate::relay_session_handoff::Handoff> {
    let text = |key| intent.get(key).and_then(Value::as_str);
    let session_ref_digest = text("session_ref_digest")?.to_owned();
    let (server, tool) = (text("mcp_server_identity_hash")?, text("mcp_tool_name")?);
    let call = guard_command::browser_hook_mcp::hook_browser_mcp_call(
        harness,
        &Value::Object(payload.clone()),
    )?;
    let Value::Object(arguments) = &call.arguments else {
        return None;
    };
    let call_digest = crate::relay_session_handoff::call_digest(harness, server, tool, arguments)?;
    launch_relayed(harness, payload, guard_home, launch).then(|| {
        crate::relay_session_handoff::Handoff {
            guard_home: Path::new(guard_home).to_path_buf(),
            call_digest,
            session_ref_digest,
            server_identity_hash: server.to_owned(),
        }
    })
}

/// The approved-call row for a browser MCP call the hook allowed on the user's approval
/// (`relay_approved_call.rs`), or `None` when the call names no browser server or tool, or its
/// launch does not run the server inside Guard's relay.
pub(crate) fn approved_call(
    harness: &str,
    payload: &Map<String, Value>,
    guard_home: &str,
    launch: HookLaunch<'_>,
) -> Option<crate::relay_approved_call::Approved> {
    let intent = super::super::review_request::browser::browser_intent(
        harness, payload, guard_home, launch,
    )?;
    let text = |key| intent.get(key).and_then(Value::as_str);
    let (server, tool) = (text("mcp_server_identity_hash")?, text("mcp_tool_name")?);
    let call = guard_command::browser_hook_mcp::hook_browser_mcp_call(
        harness,
        &Value::Object(payload.clone()),
    )?;
    let Value::Object(arguments) = &call.arguments else {
        return None;
    };
    let call_digest = crate::relay_session_handoff::call_digest(harness, server, tool, arguments)?;
    launch_relayed(harness, payload, guard_home, launch).then(|| {
        crate::relay_approved_call::Approved {
            guard_home: Path::new(guard_home).to_path_buf(),
            call_digest,
            server_identity_hash: server.to_owned(),
        }
    })
}

/// [`approved_call`] for a call the resident admitted on an accepted status alone, which may be
/// the hook leaving the call to the relay rather than the user's approval: a read that names no
/// page, any call the hook would leave to the relay now, and a call that types a saved secret are
/// never handed over this way.
pub(crate) fn approved_call_admitted(
    harness: &str,
    payload: &Map<String, Value>,
    guard_home: &str,
    launch: HookLaunch<'_>,
) -> Option<crate::relay_approved_call::Approved> {
    let intent = super::super::review_request::browser::browser_intent(
        harness, payload, guard_home, launch,
    )?;
    let fields = intent.as_object()?;
    let named = |key| {
        fields
            .get(key)
            .and_then(Value::as_str)
            .is_some_and(|text| !text.trim().is_empty())
    };
    let pageless = !named("target_origin") && !named("target_url");
    // The hook leaves only a call a site grant may cover to the relay, so any other pageless call
    // was the user's to approve, even in a session the relay is proven to be in.
    let left_to_relay = || {
        let risks = risks(&intent);
        (pageless_task(&intent, &risks) || untargeted(&intent, &risks).is_some())
            && relay_seen(Path::new(guard_home), &intent)
    };
    if pageless && (reads(&intent) || left_to_relay())
        || relay_answers(harness, payload, Path::new(guard_home))
    {
        return None;
    }
    approved_call(harness, payload, guard_home, launch)
}

/// The risk categories `intent` files.
pub(super) fn risks(intent: &Value) -> Vec<String> {
    let filed = intent.get("risk_categories").and_then(Value::as_array);
    filed
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(str::to_owned)
        .collect()
}

/// The driver identity hash of a routine read that names no target, or `None` for any other call.
pub(super) fn untargeted_read<'a>(intent: &'a Value, risks: &[String]) -> Option<&'a str> {
    untargeted(intent, risks)
        .filter(|_| reads(intent))
        .filter(|(_, tier)| *tier == GrantTier::Routine)
        .map(|(driver, _)| driver)
}

/// The driver identity hash and grant tier of a read, click or typing that names no target and that
/// a site grant may cover, or `None` for any other call.
fn untargeted<'a>(intent: &'a Value, risks: &[String]) -> Option<(&'a str, GrantTier)> {
    let fields = intent.as_object()?;
    let text = |key| {
        fields
            .get(key)
            .and_then(Value::as_str)
            .filter(|text| !text.trim().is_empty())
    };
    if text("target_origin").is_some() || text("target_url").is_some() {
        return None;
    }
    let kind = text("intent").filter(|kind| [INSPECT_INTENT, INTERACT_INTENT].contains(kind))?;
    if !surface_clean(fields) {
        return None;
    }
    let tier = grant_tier(category_for(kind)?, risks)?;
    Some((hex_text(intent, "driver_identity_hash")?, tier))
}

/// The hex digest `intent` names under `key`.
fn hex_text<'a>(intent: &'a Value, key: &str) -> Option<&'a str> {
    intent
        .get(key)
        .and_then(Value::as_str)
        .filter(|hash| !hash.is_empty() && hash.bytes().all(|byte| byte.is_ascii_hexdigit()))
}

/// Whether the approval gate saved an allow under any site selector of `driver`, or, given the
/// harness `session`, under a `session-site` selector bound to that session
/// (`browser_site_grant::site_selector`) or one that opens the gate on the user's own browser. An unreadable store reads as none, so the hook's review
/// stands.
fn driver_granted(guard_home: &Path, harness: &str, driver: &str, session: Option<&str>) -> bool {
    let Ok(Some(connection)) = open_read_only_cached(&guard_home.join(STORE_FILE_NAME)) else {
        return false;
    };
    let prefixes = match session {
        Some(session) => vec![
            format!("{SELECTOR_PREFIX}{driver}:session:{session}:site:"),
            // An open gate on the user's own browser: a durable site grant may cover the page.
            format!("{SELECTOR_PREFIX}{driver}:own:session:{session}"),
            format!("{SELECTOR_PREFIX}{driver}:own:always"),
        ],
        None => vec![format!("{SELECTOR_PREFIX}{driver}:")],
    };
    prefixes
        .iter()
        .any(|prefix| allow_saved(&connection, harness, prefix))
}

fn allow_saved(connection: &rusqlite::Connection, harness: &str, prefix: &str) -> bool {
    connection
        .query_row(
            "select 1 from policy_decisions where harness in (?1, '*') and scope = 'artifact' \
             and action = 'allow' and source = 'approval-gate' \
             and substr(artifact_id, 1, length(?2)) = ?2 limit 1",
            params![harness, prefix],
            |_| Ok(()),
        )
        .optional()
        .is_ok_and(|row| row.is_some())
}

/// `result` passed on to the relay, which decides the call.
pub(crate) fn deferred(result: &Object) -> Object {
    let mut allowed = result.clone();
    for key in ["decision", "minimum_action", "policy_action"] {
        allowed.insert(key.to_owned(), json!("allow"));
    }
    allowed.insert("reason_code".to_owned(), json!(RELAY_REASON_CODE));
    allowed.insert("reason".to_owned(), json!(RELAY_REASON));
    allowed
}

#[cfg(test)]
#[path = "hook_direct_site_grant_relay_tests.rs"]
mod tests;
