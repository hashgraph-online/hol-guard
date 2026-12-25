//! Checks what a hook call would send, and raises its answer when that is private text (B2 to B6).
//!
//! The check only tightens. It never touches a call Guard already blocks, and it leaves every
//! approval of that exact call in force.

use guard_command::browser_batch::{browser_batch_parts, BrowserBatchPart};
use guard_command::browser_hook_mcp::hook_browser_mcp_call;
use guard_command::browser_leak_step::{browser_steps, reads_storage, web_steps, LeakStep};
use guard_command::browser_mcp_intent::classify_operation;
use guard_contracts::{GuardHookEnvelopeV2, PreToolResultV1};
use serde_json::Value;
use sha2::{Digest, Sha256};

use super::route::SafeRoute;
use super::{with_session, Session};
use crate::policy_enforcement::ActionFloor;

const PRE_TOOL_USE: &str = "PreToolUse";
const TAB_KEYS: [&str; 4] = ["tabId", "tab_id", "pageId", "pageIdx"];

/// The name the session's memory is kept under. The relay's sessions are paired with it.
pub(crate) fn session_key(harness: &str, payload: &Value) -> Option<String> {
    crate::hook_direct::saved_decision::review_request::browser::session_ref_digest(
        harness,
        payload.as_object()?,
    )
}

/// What one browser or web call sends.
pub(crate) struct Call {
    /// The call is no batch. The other parts of one may leak nothing and still matter.
    pub(super) alone: bool,
    pub(crate) steps: Vec<LeakStep>,
    /// The tab the call names. Empty when it names none.
    pub(crate) tab: String,
    /// Whether this is a web fetch or a web search, which has no browser.
    pub(crate) web: bool,
    /// Whether the call reads cookies or storage.
    pub(super) stored: bool,
}

impl Call {
    pub(crate) fn read(harness: &str, payload: &Value) -> Option<Self> {
        if let Some(call) = hook_browser_mcp_call(harness, payload) {
            let parts = call.batch_parts();
            return Some(Self {
                alone: parts.is_empty(),
                steps: steps_of(parts, call.artifact.command.as_deref()?, &call.arguments),
                tab: tab_of(&call.arguments),
                web: false,
                stored: reads_storage(call.artifact.command.as_deref()?, &call.arguments),
            });
        }
        let field = |keys: [&str; 2]| keys.iter().find_map(|key| payload.get(*key));
        let tool = field(["tool_name", "toolName"])?.as_str()?;
        let arguments = field(["tool_input", "toolInput"])?;
        Some(Self {
            alone: true,
            steps: web_steps(tool, arguments)?,
            tab: String::new(),
            web: true,
            stored: false,
        })
    }

    /// The same for a call the relay forwards to `server`.
    pub(super) fn relayed(server: &str, tool: &str, arguments: &Value) -> Option<Self> {
        if classify_operation(tool, server).is_none() {
            return Some(Self {
                alone: true,
                steps: web_steps(tool, arguments)?,
                tab: String::new(),
                web: true,
                stored: false,
            });
        }
        let parts = browser_batch_parts(server, tool, arguments).unwrap_or_default();
        Some(Self {
            alone: parts.is_empty(),
            steps: steps_of(parts, tool, arguments),
            tab: tab_of(arguments),
            web: false,
            stored: reads_storage(tool, arguments),
        })
    }

    /// The call runs, or ran.
    pub(crate) fn note(&self, session: &mut Session) {
        let mut page = session.page(&self.tab).map(str::to_owned);
        let before = page.clone();
        if !self.web {
            let script = |step: &LeakStep| matches!(step, LeakStep::Script(_));
            session.scripted = self.steps.iter().any(script);
        }
        session.leaks.note_steps(&self.steps, &mut page);
        if let Some(page) = page.filter(|page| !self.web && Some(page) != before.as_ref()) {
            session.set_page(&self.tab, &page);
        }
    }
}

fn steps_of(parts: Vec<BrowserBatchPart>, tool: &str, arguments: &Value) -> Vec<LeakStep> {
    if parts.is_empty() {
        return browser_steps(tool, arguments);
    }
    parts
        .into_iter()
        .flat_map(|part| browser_steps(&part.tool, &Value::Object(part.arguments)))
        .collect()
}

fn tab_of(arguments: &Value) -> String {
    TAB_KEYS
        .iter()
        .find_map(|key| arguments.get(*key))
        .map(|tab| tab.as_str().map_or_else(|| tab.to_string(), str::to_owned))
        .filter(|tab| tab.len() <= 64)
        .unwrap_or_default()
}

/// The name of one call: the agent's own id for it, or a digest of all it says.
pub(super) fn call_name(payload: &Value) -> String {
    crate::mcp_tool_policy_provider::hook::call_id(payload)
        .unwrap_or_else(|| hex::encode(Sha256::digest(payload.to_string())))
}

/// `result`, raised when the call would leak.
pub(crate) fn apply_to_envelope(
    envelope: &GuardHookEnvelopeV2,
    harness: &str,
    event_name: &str,
    result: PreToolResultV1,
) -> PreToolResultV1 {
    if event_name != PRE_TOOL_USE
        || ActionFloor::parse(&result.minimum_action)
            .is_none_or(|floor| floor == ActionFloor::Block)
    {
        return result;
    }
    let payload = &envelope.raw_payload;
    let Some(call) = Call::read(harness, payload) else {
        return result;
    };
    // A call that names no session is checked by its own words alone.
    let key = session_key(harness, payload).unwrap_or_default();
    let answer = with_session(&key, |session| {
        let page = session.page(&call.tab).map(str::to_owned);
        let page = page.filter(|_| !call.web);
        let leaks = session.leaks.check_steps(&call.steps, page.as_deref());
        let name = call_name(payload);
        let answer = session.answer(&leaks, &name)?;
        session.stop(&name, leaks, result.clone());
        Some(answer)
    });
    if let Some(reason) = answer {
        return raised(result, reason);
    }
    // Only a session Guard can tell apart can be told that this is a second try.
    let route = SafeRoute::of(&call, &result).filter(|_| !key.is_empty());
    let reason = route.and_then(|route| {
        with_session(&key, |session| {
            session.reroute(route, &call, &call_name(payload))
        })
    });
    match reason {
        // The review keeps its code, so every approval of it still answers it.
        Some(reason) => PreToolResultV1 { reason, ..result },
        None => result,
    }
}

/// `result` as a review for text that is leaving.
fn raised(mut result: PreToolResultV1, reason: String) -> PreToolResultV1 {
    let below =
        |action: &str| ActionFloor::parse(action).is_none_or(|action| action < ActionFloor::Review);
    if below(&result.minimum_action) {
        result.minimum_action = "review".into();
    }
    if below(&result.policy_action) {
        result.policy_action = "review".into();
    }
    result.decision = "deny".into();
    result.explicitly_benign = false;
    // The new reason also replaces an earlier review's: an approval for the site alone says
    // nothing about text from another place.
    result.reason_code = super::REASON_CODE.into();
    result.reason = reason;
    result
}

/// The answer to a call [`apply_to_envelope`] stopped, once what the person `allowed` for good is
/// taken out. Nothing when that changes nothing, or Guard no longer knows the call.
pub(crate) fn without_allowed(
    harness: &str,
    payload: &Value,
    allowed: impl Fn(&str) -> bool,
) -> Option<PreToolResultV1> {
    let key = session_key(harness, payload)?;
    let name = call_name(payload);
    let (leaks, without) = with_session(&key, |session| {
        let stopped = session.stopped.iter().find(|(call, ..)| *call == name)?;
        Some((stopped.1.clone(), stopped.2.clone()))
    })?;
    // The store is read without holding up the other sessions.
    let left: Vec<_> = leaks
        .iter()
        .filter(|leak| !crate::browser_leak_key::of(&leak.finding).is_some_and(|key| allowed(&key)))
        .cloned()
        .collect();
    if left.len() == leaks.len() {
        return None;
    }
    with_session(&key, |session| {
        session.unhold(&name);
        let Some(reason) = session.answer(&left, &name) else {
            if ActionFloor::parse(&without.minimum_action)
                .is_some_and(|floor| floor < ActionFloor::Review)
            {
                if let Some(call) = Call::read(harness, payload) {
                    call.note(session);
                }
            }
            return Some(without);
        };
        Some(raised(without, reason))
    })
}

/// Remembers a call Guard lets run. A held call is remembered when the agent's own hook reports
/// that it ran.
pub(crate) fn note_verdict(
    envelope: &GuardHookEnvelopeV2,
    harness: &str,
    event_name: &str,
    result: &PreToolResultV1,
) {
    let runs = envelope.recording_only
        || ActionFloor::parse(&result.minimum_action)
            .is_some_and(|floor| floor < ActionFloor::Review);
    if event_name != PRE_TOOL_USE || !runs {
        return;
    }
    let payload = &envelope.raw_payload;
    if let (Some(key), Some(call)) = (session_key(harness, payload), Call::read(harness, payload)) {
        with_session(&key, |session| call.note(session));
    }
}
