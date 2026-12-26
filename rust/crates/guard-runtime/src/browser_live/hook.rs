//! Stop, pause, the ask cap and the strip for browser calls the agent's hook reports
//! (BPN-T068 to BPN-T071).
//!
//! The hook lane refuses a held session's call as the last layer of the pre-tool chain, so no
//! saved approval lifts it and Watch mode does not let it through. The cap comes later, where the
//! card would be filed: a call that a saved approval or a site grant covers asks nothing, so it
//! never counts.
//!
//! A hook that names no session cannot be held alone, and its calls are not listed. A browser
//! that Guard relays is held by the relay as well (`mcp_relay_decide_live.rs`).

use std::path::Path;

use guard_command::browser_hook_mcp::hook_browser_mcp_call;
use guard_contracts::{GuardHookEnvelopeV2, PreToolResultV1};
use serde_json::{Map, Value};

use super::call::{Call, HOOK_ROUTE};
use super::control;
use crate::hook_direct::saved_decision::review_request::browser::{
    browser_intent, session_ref_digest, HookLaunch,
};
use crate::local_store_read::{open_read_only, STORE_FILE_NAME};

type Refusal = (&'static str, &'static str);

/// The browser call `payload` reports, or `None` when it reports none or names no session.
pub(crate) fn call(
    guard_home: &Path,
    harness: &str,
    payload: &Map<String, Value>,
    launch: HookLaunch<'_>,
) -> Option<Call> {
    let key = session_ref_digest(harness, payload)?;
    let called = hook_browser_mcp_call(harness, &Value::Object(payload.clone()))?;
    let intent = browser_intent(harness, payload, &guard_home.to_string_lossy(), launch)?;
    let none = Map::new();
    Call::of(
        guard_home,
        key,
        harness,
        HOOK_ROUTE,
        &intent,
        called.arguments.as_object().unwrap_or(&none),
        None,
    )
}

/// Adds to the session's activity that a page the agent opened now shows the site of `address`.
pub(crate) fn moved(envelope: &GuardHookEnvelopeV2, harness: &str, address: &str) {
    let source = &envelope.source;
    let launch = HookLaunch {
        workspace: source.cwd.as_deref(),
        home_dir: Some(&source.home_dir),
    };
    let ran = envelope
        .raw_payload
        .as_object()
        .and_then(|payload| call(Path::new(&source.guard_home), harness, payload, launch));
    let site = guard_browser_relay::targets::origin(address);
    if let Some((ran, site)) = ran.zip(site) {
        ran.moved_to(site).acted_soon();
    }
}

/// The refusal a stop or a pause leaves for the browser call `payload` reports. A state that
/// cannot be read refuses the call too.
pub(crate) fn held(
    guard_home: &Path,
    harness: &str,
    payload: &Map<String, Value>,
) -> Option<Refusal> {
    let key = session_ref_digest(harness, payload)?;
    hook_browser_mcp_call(harness, &Value::Object(payload.clone()))?;
    let unreadable = Some((control::UNREADABLE_REASON, control::UNREADABLE_LINE));
    match open_read_only(&guard_home.join(STORE_FILE_NAME)) {
        Ok(None) => None,
        Ok(Some(connection)) => {
            control::refusal(&connection, &key, super::now_unix()).unwrap_or(unreadable)
        }
        Err(_) => unreadable,
    }
}

/// Whether Watch only records this call. A stop or a pause is the user's own order, so a call of a
/// held session is answered as in Protect.
pub(crate) fn only_recorded(envelope: &GuardHookEnvelopeV2, harness: &str, event: &str) -> bool {
    envelope.recording_only
        && !(event == "PreToolUse"
            && envelope.raw_payload.as_object().is_some_and(|payload| {
                held(Path::new(&envelope.source.guard_home), harness, payload).is_some()
            }))
}

/// Whether `result` is the refusal a stop or a pause left.
pub(crate) fn refused(result: &PreToolResultV1) -> bool {
    [
        control::STOPPED_REASON,
        control::PAUSED_REASON,
        control::UNREADABLE_REASON,
    ]
    .contains(&result.reason_code.as_str())
}

/// A best-effort strip write chosen at the policy boundary, but not yet queued.
pub(crate) enum Observation {
    Blocked(Call),
    Refused(Call),
    Acted(Call),
}

impl Observation {
    pub(crate) fn enqueue(self) {
        match self {
            Self::Blocked(call) => call.blocked_soon(),
            Self::Refused(call) => call.refused_soon(),
            Self::Acted(call) => call.acted_soon(),
        }
    }
}

/// Refuses a call from a stopped or paused session and prepares its strip observation.
pub(crate) fn evaluate_for_envelope(
    envelope: &GuardHookEnvelopeV2,
    harness: &str,
    mut result: PreToolResultV1,
) -> (PreToolResultV1, Option<Observation>) {
    let Some(payload) = envelope.raw_payload.as_object() else {
        return (result, None);
    };
    if result.action.event == "UserPromptSubmit" {
        return (result, None);
    }
    let source = &envelope.source;
    let guard_home = Path::new(&source.guard_home);
    let launch = HookLaunch {
        workspace: source.cwd.as_deref(),
        home_dir: Some(&source.home_dir),
    };
    if result.minimum_action == "block" {
        let observation = call(guard_home, harness, payload, launch).map(Observation::Blocked);
        return (result, observation);
    }
    if let Some((reason_code, reason)) = held(guard_home, harness, payload) {
        let observation = call(guard_home, harness, payload, launch).map(Observation::Refused);
        result.decision = "deny".into();
        result.minimum_action = "block".into();
        result.policy_action = "block".into();
        result.reason_code = reason_code.into();
        result.reason = reason.into();
        result.explicitly_benign = false;
        return (result, observation);
    }
    let observation = if result.decision == "allow" || envelope.recording_only {
        call(guard_home, harness, payload, launch).map(Observation::Acted)
    } else {
        None
    };
    (result, observation)
}

#[cfg(test)]
fn apply_to_envelope(
    envelope: &GuardHookEnvelopeV2,
    harness: &str,
    result: PreToolResultV1,
) -> PreToolResultV1 {
    let (verdict, observation) = evaluate_for_envelope(envelope, harness, result);
    if let Some(observation) = observation {
        observation.enqueue();
    }
    verdict
}

#[cfg(test)]
#[path = "../browser_live_hook_tests.rs"]
mod tests;
