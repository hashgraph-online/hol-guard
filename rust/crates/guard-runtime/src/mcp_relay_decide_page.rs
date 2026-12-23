//! BP-T062: confirm the page before a site grant covers a call that names no
//! URL.
//!
//! The relay learns the page from the driver's answers, so the page it sends
//! is the one the last answered call reported. A page can move on its own
//! after that answer (a delayed redirect, a script navigation), and a call
//! with no URL of its own acts on wherever the page is now. So when a site
//! grant would allow such a call only because of the page the relay sent, the
//! resident does not allow it on that report:
//!
//! - when the call is allowed without the page as well, the page did not
//!   decide it and the answer stands;
//! - when the matched first-party profile declares a page probe, the resident
//!   asks the relay to send it and decide the call again with the page it
//!   reports, marked confirmed;
//! - otherwise the call is decided as if no page were known, which leaves it
//!   to review.
//!
//! A confirmed page is decided as sent. A probe that fails or reports no page
//! sends no page at all, so the call is reviewed. A grant allow decided on a
//! confirmed page carries [`CONFIRMED_SIGNAL`] in its decision's signals, so the
//! call's receipt records that Guard confirmed the page itself rather than
//! taking the driver's report: through its page probe on the MCP relay, or
//! through the browser events the protocol relay tracks.

use super::{Answer, McpRelayDecideRequestV1, Resolved};
use guard_command::browser_driver_match::{match_browser_driver, BrowserToolCallIdentity};
use guard_command::browser_first_party_drivers::first_party_browser_drivers;
use guard_command::effect_decision::GuardAction;
use serde::Deserialize;
use serde_json::{Map, Value};

/// The page a relayed browser session is on, as its driver last reported it.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct BrowserPageV1 {
    pub(crate) url: String,
    /// Read from the page probe just before this decide.
    #[serde(default)]
    pub(crate) confirmed: bool,
    /// On a site other than the one a grant last covered (`mcp_relay_browser_page.rs`).
    #[serde(default)]
    pub(crate) left_granted_site: bool,
    /// On a site the session first reached partway through the task (`mcp_relay_browser_page.rs`).
    #[serde(default)]
    pub(crate) reached_mid_task: bool,
    /// BP-T086: the SHA-256 hashes of the scripts the confirmed page's main document loaded, as
    /// the protocol relay inventoried them. Empty when unknown.
    #[serde(default)]
    pub(crate) script_hashes: Vec<String>,
    /// PRD B5: the site a grant last covered in the session, so a call whose site imitates it
    /// can say so on its card. Grants store only a digest of the site, so only the relay knows it.
    #[serde(default)]
    pub(crate) granted_origin: Option<String>,
}

impl BrowserPageV1 {
    /// BP-T062: mark an intent whose site came from this page as off the site a grant last
    /// covered ("Outside the site you allowed") or first reached partway through the task
    /// ("First visit in this task"). An intent that names its own site is left alone, except that
    /// any intent whose site imitates the granted one is marked `lookalike_of` (PRD B5).
    pub(crate) fn mark_intent(&self, intent: &mut Value) {
        let Some(intent) = intent.as_object_mut() else {
            return;
        };
        let imitated = self.granted_origin.as_deref().and_then(|granted| {
            let origin = intent.get("target_origin").and_then(Value::as_str)?;
            guard_command::browser_lookalike::origin_imitates(origin, granted)
        });
        if let Some(imitated) = imitated {
            intent.insert("lookalike_of".to_owned(), Value::String(imitated));
        }
        if intent.get("origin_source").and_then(Value::as_str)
            != Some(crate::browser_page_scope::PAGE_ORIGIN_SOURCE)
        {
            return;
        }
        for (flag, set) in [
            ("left_granted_site", self.left_granted_site),
            ("first_visit_in_task", self.reached_mid_task),
        ] {
            if set {
                intent.insert(flag.to_owned(), Value::Bool(true));
            }
        }
    }
}

/// PRD B5: `metadata` with the site a grant last covered, so the risk pass adds the look-alike
/// category for a call whose site imitates it, as it does for a bundled match. The card reads the
/// same fact through [`BrowserPageV1::mark_intent`].
pub(super) fn with_granted_site(
    mut metadata: Map<String, Value>,
    page: Option<&BrowserPageV1>,
) -> Map<String, Value> {
    let granted = page
        .and_then(|page| page.granted_origin.as_deref())
        .filter(|granted| !granted.is_empty());
    if let Some(granted) = granted {
        metadata.insert(
            guard_command::browser_lookalike::GRANTED_SITE_KEY.to_owned(),
            Value::String(granted.to_owned()),
        );
    }
    metadata
}

/// The decision source of an allow a temporary grant gave.
const GRANT_SOURCE: &str = "temporary-mcp-grant";
/// The signal a grant allow decided on a page Guard confirmed carries, whether
/// its page probe or the protocol relay's tracked browser events confirmed it.
pub(crate) const CONFIRMED_SIGNAL: &str = "browser_page_guard_confirmed";

/// What the unconfirmed page check leaves of a decision.
pub(super) enum Checked {
    /// The page did not decide the call.
    Keep,
    /// Send the driver's page probe and decide again.
    Probe(Answer),
    /// Decide the call as if no page were known.
    Unpaged(Box<Resolved>),
}

/// Whether `decision` is a grant allow on a page the relay has not confirmed.
pub(super) fn needs_confirming(
    request: &McpRelayDecideRequestV1,
    decision: &crate::mcp_tool_policy_decision::Decision,
) -> bool {
    request
        .browser_page
        .as_ref()
        .is_some_and(|page| !page.confirmed)
        && decision.action == GuardAction::Allow
        && decision.source == GRANT_SOURCE
}

/// Record on `decision` that a grant allowed it on a page Guard just
/// confirmed. Any other decision is left as it is.
pub(super) fn mark_confirmed(
    request: &McpRelayDecideRequestV1,
    decision: &mut crate::mcp_tool_policy_decision::Decision,
) {
    let probed = request
        .browser_page
        .as_ref()
        .is_some_and(|page| page.confirmed);
    if probed
        && decision.action == GuardAction::Allow
        && decision.source == GRANT_SOURCE
        && !decision
            .signals
            .iter()
            .any(|signal| signal == CONFIRMED_SIGNAL)
    {
        decision.signals.push(CONFIRMED_SIGNAL.to_owned());
    }
}

/// `request` without its page, decided again to see whether the page mattered.
pub(super) fn unpaged(request: &McpRelayDecideRequestV1) -> McpRelayDecideRequestV1 {
    let mut unpaged = request.clone();
    unpaged.browser_page = None;
    unpaged
}

/// What to do with a grant allow on an unconfirmed page, given the same call
/// decided without the page.
pub(super) fn check(request: &McpRelayDecideRequestV1, unpaged: Resolved) -> Checked {
    if unpaged.decision.action == GuardAction::Allow {
        return Checked::Keep;
    }
    match probe(request) {
        Some(answer) => Checked::Probe(answer),
        None => Checked::Unpaged(Box::new(unpaged)),
    }
}

/// A local destination must not be forwarded on an unknown source page. A
/// previously observed public site already supplies the strict risk fact;
/// otherwise the existing one-shot driver probe must actually name a page. A
/// driver that verified the blank page a browser Guard starts on names a source
/// too: the session has not navigated yet, so no page drove the call.
pub(super) fn local_source_gate(
    request: &McpRelayDecideRequestV1,
    artifact: &guard_contracts::McpToolCallArtifactV1,
) -> Result<Option<Answer>, &'static str> {
    let browser = guard_contracts::BrowserMcpArtifactV1 {
        name: artifact.name.clone(),
        command: artifact.command.clone(),
        metadata: artifact.metadata.clone(),
    };
    let arguments = Value::Object(crate::browser_grant_scope::arguments_map(
        &request.arguments,
    ));
    if !guard_command::browser_local_reach::opens_local_destination(&browser, &arguments) {
        return Ok(None);
    }
    // A verified blank page is the source a browser Guard starts on: the session has not
    // navigated yet, so nothing on a page drove the call. A top-level report cannot establish a
    // frame's source, and neither can a blank one.
    let frame_scoped = arguments
        .as_object()
        .is_some_and(crate::browser_page_scope::frame_scoped_arguments);
    let known_source = (request.browser_blank_source && !frame_scoped)
        || request.browser_page.as_ref().is_some_and(|page| {
            // A top-level page report cannot establish a frame's source. Only
            // count a source the existing risk projection can actually see.
            let Some(arguments) = arguments.as_object() else {
                return false;
            };
            let metadata =
                crate::browser_page_scope::with_step_page(&Map::new(), arguments, Some(&page.url));
            metadata
                .get(guard_command::browser_step_kind::STEP_PAGE_KEY)
                .and_then(Value::as_str)
                .and_then(guard_command::browser_local_reach::reach)
                .is_some()
        });
    if known_source
        || crate::browser_read_sites::opened_public_site(
            request.noise_session.as_deref(),
            &request.build.harness,
        )
    {
        return Ok(None);
    }
    if request.browser_page_probe {
        if let Some(answer) = probe(request) {
            return Ok(Some(answer));
        }
    }
    Err("browser_local_source_unconfirmed")
}

/// BP-T057: the page probe to send for a reviewed call when the relay knows no page. A driver
/// whose ordinary answers name no page leaves the relay without one, so without this a site grant
/// could never cover its calls that carry no URL. The relay asks only when it has no page, no call
/// in flight and no probe answer for this call, so the call is decided again at most once, with the
/// page the probe confirmed or with none.
pub(super) fn probe_unknown(
    request: &McpRelayDecideRequestV1,
    decision: &crate::mcp_tool_policy_decision::Decision,
) -> Option<Answer> {
    if request.browser_page.is_some()
        || !request.browser_page_probe
        || decision.action != GuardAction::Review
    {
        return None;
    }
    probe(request)
}

/// The page probe the first-party profile that claims this call declares.
fn probe(request: &McpRelayDecideRequestV1) -> Option<Answer> {
    let tool = request.build.tool_name.as_str();
    let call = BrowserToolCallIdentity {
        harness_tool_name: tool,
        mcp_server_name: Some(request.build.server_name.as_str()),
        mcp_tool_name: Some(tool),
        package: None,
    };
    let matched = match_browser_driver(first_party_browser_drivers(), &call)?;
    let probe = matched.driver.page_probe.as_ref()?;
    let arguments: Map<String, Value> = probe
        .arguments
        .iter()
        .map(|(key, value)| (key.clone(), Value::String(value.clone())))
        .collect();
    Some(Answer::ConfirmPage {
        tool: probe.tool.clone(),
        arguments,
    })
}

#[cfg(test)]
#[path = "mcp_relay_decide_page_tests.rs"]
mod tests;
