//! Checks what a hook call would send, and raises its answer when that is private text (B2 to B6).
//!
//! The check only tightens. It never touches a call Guard already blocks, and it leaves every
//! approval of that exact call in force.

use std::collections::HashMap;

use guard_command::browser_batch::{browser_batch_parts, BrowserBatchPart};
use guard_command::browser_driver_step::DriverCall;
use guard_command::browser_hook_mcp::{cursor_relay_server, hook_browser_mcp_call};
use guard_command::browser_leak_address::site_of;
use guard_command::browser_leak_pages::Pages;
use guard_command::browser_leak_step::{
    browser_steps, reads_storage, web_steps, LeakStep, TabStep,
};
use guard_command::browser_mcp_intent::classify_operation;
use guard_command::browser_product_step::ProductCall;
use guard_contracts::{BrowserMcpArtifactV1, GuardHookEnvelopeV2, PreToolResultV1};
use serde_json::Value;
use sha2::{Digest, Sha256};

use super::route::SafeRoute;
use super::{note_shared_browser, with_session, Session};
use crate::policy_enforcement::ActionFloor;

const PRE_TOOL_USE: &str = "PreToolUse";
/// Where the browser intent looks for the page of a call that names none.
const CURRENT_PAGE: &str = "browser_current_page_url";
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
    pub(crate) steps: Vec<TabStep>,
    /// Where a batch reads: each tab, and the address the batch opened in it before.
    read_at: Vec<(String, Option<String>)>,
    /// The tab the call names. Empty when it names none.
    pub(crate) tab: String,
    /// Whether this is a web fetch or a web search, which has no browser.
    pub(crate) web: bool,
    /// Whether the call reads cookies or storage.
    pub(super) stored: bool,
    /// The public driver reads the page and does not say which one that was. The page may have
    /// moved itself since the driver last said.
    pub(super) unsaid: bool,
    /// The server behind a browser call, in lowercase.
    pub(super) server: Option<String>,
}

impl Call {
    pub(crate) fn read(harness: &str, payload: &Value) -> Option<Self> {
        if let Some(call) = hook_browser_mcp_call(harness, payload) {
            let tool = call.artifact.command.as_deref()?;
            let server = if harness == "cursor" {
                // The hook reads only the package Cursor starts, and the relay goes by its own name.
                cursor_relay_server(payload)
            } else {
                let named = call.artifact.metadata.get("server_name");
                named.and_then(Value::as_str).map(str::to_owned)
            };
            return Some(Self {
                server: server.map(|server| server.to_lowercase()),
                unsaid: DriverCall::read(harness, payload)
                    .is_some_and(|driver| driver.leaves_its_page_unsaid()),
                ..Self::browser(call.batch_parts(), tool, &call.arguments)
            });
        }
        let field = |keys: [&str; 2]| keys.iter().find_map(|key| payload.get(*key));
        let tool = field(["tool_name", "toolName"])?.as_str()?;
        let arguments = field(["tool_input", "toolInput"])?;
        Self::of_web(tool, arguments)
    }

    /// The addresses the call opens.
    pub(super) fn opened(&self) -> impl Iterator<Item = &str> {
        self.steps.iter().filter_map(|step| match &step.step {
            LeakStep::Open(address) => Some(address.as_str()),
            _ => None,
        })
    }

    fn of_web(tool: &str, arguments: &Value) -> Option<Self> {
        Some(Self {
            alone: true,
            steps: in_tab("", web_steps(tool, arguments)?).collect(),
            read_at: Vec::new(),
            tab: String::new(),
            web: true,
            stored: false,
            unsaid: false,
            server: None,
        })
    }

    fn browser(parts: Vec<BrowserBatchPart>, tool: &str, arguments: &Value) -> Self {
        let tab = tab_of(arguments);
        let mut call = Self {
            alone: parts.is_empty(),
            steps: Vec::new(),
            read_at: Vec::new(),
            web: false,
            stored: reads_storage(tool, arguments),
            unsaid: false,
            server: None,
            tab,
        };
        if parts.is_empty() {
            call.steps = in_tab(&call.tab, browser_steps(tool, arguments)).collect();
        }
        let mut opened = HashMap::new();
        for part in parts {
            let arguments = Value::Object(part.arguments);
            let tab = Some(tab_of(&arguments)).filter(|tab| !tab.is_empty());
            let tab = tab.unwrap_or_else(|| call.tab.clone());
            let steps = browser_steps(&part.tool, &arguments);
            for step in &steps {
                if let LeakStep::Open(address) = step {
                    opened.insert(tab.clone(), address.clone());
                }
            }
            call.read_at.push((tab.clone(), opened.get(&tab).cloned()));
            call.steps.extend(in_tab(&tab, steps));
        }
        call
    }

    /// Whether the answer holds text of more than one site, so that Guard cannot say whose it is.
    pub(super) fn mixes_sites(&self, pages: &Pages) -> bool {
        let mut sites = self.read_at.iter().map(|(tab, opened)| {
            opened
                .as_deref()
                .or_else(|| pages.get(tab))
                .and_then(site_of)
        });
        let first = sites.next();
        sites.any(|site| Some(site) != first)
    }

    /// The same for a call the relay forwards to `server`.
    pub(super) fn relayed(server: &str, tool: &str, arguments: &Value) -> Option<Self> {
        if classify_operation(tool, server).is_none() {
            return Self::of_web(tool, arguments);
        }
        let parts = browser_batch_parts(server, tool, arguments).unwrap_or_default();
        Some(Self {
            server: Some(server.to_lowercase()),
            ..Self::browser(parts, tool, arguments)
        })
    }

    /// The call runs, or ran.
    pub(crate) fn note(&self, session: &mut Session) {
        if self.web {
            let mut none = Pages::default();
            session.leaks.note_steps(&self.steps, &mut none);
            return;
        }
        let script = |step: &TabStep| matches!(step.step, LeakStep::Script(_));
        session.scripted = self.steps.iter().any(script);
        session.leaks.note_steps(&self.steps, &mut session.pages);
    }
}

fn in_tab(tab: &str, steps: Vec<LeakStep>) -> impl Iterator<Item = TabStep> + '_ {
    steps.into_iter().map(move |step| TabStep {
        tab: tab.to_owned(),
        step,
    })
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
        let leaks = session.leaks.check_steps(&call.steps, &session.pages);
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

/// Gives a step in a product browser the page it works on and the name of what it uses, as far as
/// Guard knows them, so the card is about that site and the person's answer covers it there.
pub(crate) fn name_page(
    harness: &str,
    payload: &Value,
    artifact: &mut BrowserMcpArtifactV1,
    arguments: &mut Value,
) {
    let Some((call, key)) = ProductCall::read(harness, payload).zip(session_key(harness, payload))
    else {
        return;
    };
    let Some(target) = with_session(&key, |session| session.tabs_of(&call).target(&call)) else {
        return;
    };
    artifact
        .metadata
        .insert(CURRENT_PAGE.to_owned(), Value::String(target.page));
    if let Some((element, fields)) = target.element.zip(arguments.as_object_mut()) {
        fields.insert("element".to_owned(), Value::String(element));
    }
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
    if event_name != PRE_TOOL_USE {
        return;
    }
    let payload = &envelope.raw_payload;
    if !runs {
        let asked = session_key(harness, payload).zip(DriverCall::read(harness, payload));
        if let Some((key, driver)) = asked {
            with_session(&key, |session| session.pages_of(&driver).asked(&driver));
            note_shared_browser(&key, &driver);
        }
        return;
    }
    if let (Some(key), Some(call)) = (session_key(harness, payload), Call::read(harness, payload)) {
        let driver = DriverCall::read(harness, payload);
        with_session(&key, |session| {
            if let Some(product) = ProductCall::read(harness, payload) {
                session.tabs_of(&product).starts(&product);
            }
            if let Some(driver) = &driver {
                session.pages_of(driver).starts(driver);
            }
            call.note(session);
        });
        if let Some(driver) = driver {
            note_shared_browser(&key, &driver);
        }
    }
}
