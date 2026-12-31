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
//!
//! A review names the page's site on its card and offers to allow or block it, so it too waits for
//! the probe when the page is only remembered: [`probe_stale`].
//!
//! A step on a loopback development page is quiet with no grant (D10), and one that names no
//! address rests on the page in the same way, so it is held to the same rule. So is a mocked
//! development server, which is quiet only on that server's own pages (PRD C12): [`probe_mock`]
//! asks for the page before the call goes out quietly.

use super::{Answer, McpRelayDecideRequestV1, Resolved};
use crate::browser_fill::{self, Fill};
use crate::browser_team_policy;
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

/// Whether `decision` is an allow that may rest on a page the relay has not confirmed: a site
/// grant's, or a quiet step on a loopback development server.
pub(super) fn needs_confirming(
    request: &McpRelayDecideRequestV1,
    decision: &crate::mcp_tool_policy_decision::Decision,
) -> bool {
    request
        .browser_page
        .as_ref()
        .is_some_and(|page| !page.confirmed)
        && decision.action == GuardAction::Allow
        && [GRANT_SOURCE, LOOPBACK_SOURCE].contains(&decision.source.as_str())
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

/// Whether a site grant allowed this call on a page Guard confirmed. The relay remembers that
/// page's site as the one the user allowed; a page confirmed for a mock or a saved secret is
/// not, and neither is one where only the clean session made the step quiet.
pub(super) fn granted_on_confirmed(decision: &crate::mcp_tool_policy_decision::Decision) -> bool {
    decision.summary != browser_fill::BOUND
        && decision.summary != crate::mcp_tool_policy_flow::CLEAN
        && !signs_in(decision)
        && decision
            .signals
            .iter()
            .any(|signal| signal == CONFIRMED_SIGNAL)
}

/// Whether the call was allowed only because it presses the sign-in button after Guard's own fill.
pub(super) fn signs_in(decision: &crate::mcp_tool_policy_decision::Decision) -> bool {
    decision.action == GuardAction::Allow
        && decision.source == GRANT_SOURCE
        && decision.summary == browser_fill::SIGNS_IN
}

/// `request` without its page, decided again to see whether the page mattered.
pub(super) fn unpaged(request: &McpRelayDecideRequestV1) -> McpRelayDecideRequestV1 {
    let mut unpaged = request.clone();
    unpaged.browser_page = None;
    unpaged
}

/// What to do with an allow on an unconfirmed page, given the same call decided without the page.
pub(super) fn check(request: &McpRelayDecideRequestV1, unpaged: Resolved) -> Checked {
    if unpaged.decision.action == GuardAction::Allow {
        return Checked::Keep;
    }
    match probe(request) {
        Some(answer) => Checked::Probe(answer),
        None => Checked::Unpaged(Box::new(unpaged)),
    }
}

/// Whether the call goes to a card: an ordinary review, or an ask the settings raised.
fn asks(decision: &crate::mcp_tool_policy_decision::Decision) -> bool {
    decision.action == GuardAction::Review
        || (decision.action == GuardAction::RequireReapproval
            && decision.summary == browser_team_policy::ALWAYS_ASK)
}

/// Whether the settings' blocked list refused the call. On a page only the relay remembers, the
/// browser may have left that site since.
fn blocked_site(decision: &crate::mcp_tool_policy_decision::Decision) -> bool {
    decision.action == GuardAction::Block && decision.summary == browser_team_policy::BLOCKED_SITE.1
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
    if request.browser_page.is_some() || !request.browser_page_probe || !asks(decision) {
        return None;
    }
    probe(request)
}

/// The page probe to send before a call that names no site goes to review, or is refused for a
/// blocked site, on the page the relay remembers. The card names that page's site and offers to allow or block it, so it is read from the
/// browser first: the page may have moved on by itself after the driver's last answer. A decide that
/// carries the answer to its own card follows the one whose probe confirmed the page. The call is
/// decided again at most once: a probed page arrives confirmed, and a failed probe sends none.
pub(super) fn probe_stale(
    request: &McpRelayDecideRequestV1,
    resolved: &Resolved,
) -> Option<Answer> {
    let unconfirmed = request
        .browser_page
        .as_ref()
        .is_some_and(|page| !page.confirmed);
    if !unconfirmed
        || request.inline.answer.is_some()
        || !(asks(&resolved.decision) || blocked_site(&resolved.decision))
    {
        return None;
    }
    let found = super::ask_row::project(request, &resolved.identity.artifact).ok()?;
    let source = found
        .browser_intent?
        .get("origin_source")?
        .as_str()?
        .to_owned();
    (source == crate::browser_page_scope::PAGE_ORIGIN_SOURCE)
        .then(|| probe(request))
        .flatten()
}

/// The decision source of a quiet action on a loopback development server.
const LOOPBACK_SOURCE: &str = "browser-loopback-quiet";
/// The risk only a mocked request carries among the quiet loopback actions.
const MOCK_CATEGORY: &str = "browser_privileged";

/// BP-T085: the page probe to send before a mocked development server goes out quietly. The mock
/// names the server and not the page, and a page can move to another site after the driver's last
/// answer, so the page the relay remembers does not show where the browser is. The call is decided
/// again at most once: a probed page arrives confirmed. A mock on no known page is a review, which
/// [`probe_unknown`] probes for, and it stays one when the probe names no page.
pub(super) fn probe_mock(
    request: &McpRelayDecideRequestV1,
    decision: &crate::mcp_tool_policy_decision::Decision,
) -> Option<Answer> {
    let unconfirmed = request
        .browser_page
        .as_ref()
        .is_some_and(|page| !page.confirmed);
    let quiet_mock = decision.action == GuardAction::Allow
        && decision.source == LOOPBACK_SOURCE
        && decision
            .risk_categories
            .iter()
            .any(|category| category == MOCK_CATEGORY);
    if !unconfirmed || !quiet_mock {
        return None;
    }
    probe(request)
}

/// BPN-T074: how a call that types saved secrets stands on the page the relay sent. The relay
/// matches its own driver by package, so its word that it can type the value names a typing call
/// as well as the profile does.
///
/// A decide that carries the answer to its own card follows the one whose probe confirmed the page,
/// with nothing sent to the driver in between, so its page counts as confirmed. The protocol relay
/// reads the site once more before the value goes in.
pub(super) fn fill(request: &McpRelayDecideRequestV1) -> Option<Fill> {
    let arguments = crate::browser_grant_scope::arguments_map(&request.arguments);
    let home = std::path::Path::new(&request.guard_home);
    let page = request
        .browser_page
        .as_ref()
        .map(|page| browser_fill::Page {
            url: &page.url,
            confirmed: page.confirmed || request.inline.answer.is_some(),
        });
    let Some(named) = browser_fill::named(&arguments) else {
        let tool = request.build.tool_name.as_str();
        return request
            .browser_sign_in_ready
            .then(|| browser_fill::signing_in(home, tool, &arguments, page))?;
    };
    if !request.browser_fill_ready && !browser_fill::types_text(&identity(request), &arguments) {
        return None;
    }
    Some(browser_fill::standing(
        home,
        &named,
        request.browser_fill_ready,
        page,
    ))
}

/// Whether the call is an ordinary step in a throw-away browser, on a page Guard confirmed.
pub(super) fn first_click(request: &McpRelayDecideRequestV1) -> bool {
    let page = request.browser_page.as_ref();
    request.browser_first_click
        && page.is_some_and(|page| page.confirmed || request.inline.answer.is_some())
}

/// The page probe to send before such a step is asked about.
pub(super) fn probe_first_click(
    request: &McpRelayDecideRequestV1,
    decision: &crate::mcp_tool_policy_decision::Decision,
) -> Option<Answer> {
    let known = request.browser_page.as_ref();
    let unconfirmed = known.map_or(request.browser_page_probe, |page| !page.confirmed);
    let asks = decision.action == GuardAction::Review && request.inline.answer.is_none();
    if !request.browser_first_click || !unconfirmed || !asks {
        return None;
    }
    probe(request)
}

/// The page probe to send before a saved secret is typed: whatever allows the call, its value
/// goes only to a page Guard confirmed itself.
pub(super) fn probe_fill(request: &McpRelayDecideRequestV1, fill: Option<&Fill>) -> Option<Answer> {
    let unconfirmed = request.browser_page.is_some() || request.browser_page_probe;
    if !unconfirmed || !fill.is_some_and(Fill::needs_page) {
        return None;
    }
    probe(request)
}

fn identity(request: &McpRelayDecideRequestV1) -> BrowserToolCallIdentity<'_> {
    let tool = request.build.tool_name.as_str();
    BrowserToolCallIdentity {
        harness_tool_name: tool,
        mcp_server_name: Some(request.build.server_name.as_str()),
        mcp_tool_name: Some(tool),
        package: None,
    }
}

/// The page probe the first-party profile that claims this call declares.
fn probe(request: &McpRelayDecideRequestV1) -> Option<Answer> {
    let matched = match_browser_driver(first_party_browser_drivers(), &identity(request))?;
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
