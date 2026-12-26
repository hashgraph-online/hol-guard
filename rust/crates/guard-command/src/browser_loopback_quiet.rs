//! D10: routine browser actions on a loopback development origin settle with no card.
//!
//! A coding agent starts a dev server and checks the page. The shell side already relieves a
//! loopback read of a dev server (`pretool/curl_reads.rs`); the browser quiet set has the same
//! shape and the same exclusions. An action is quiet only when every one of these holds:
//!
//! - it is routine: navigation, inspection or interaction, and nothing else Guard flagged, so a
//!   sensitive surface, a shared profile, transfer or a privileged action is never quiet;
//! - its target URL is known, from its own arguments or the page the driver reports, and is an
//!   `http` or `https` URL on a loopback host, with no user name or password and no
//!   secret-shaped path, query or fragment (the shell check's URL screen);
//! - the port is one development servers bind by default and not one in
//!   [`LOCAL_ADMIN_PORTS`](crate::pretool::curl_reads::LOCAL_ADMIN_PORTS);
//! - Guard's daemon cannot be on that port: not its own approval center (R-SELF), and, while no
//!   state file records the daemon's port, nowhere in its fallback range;
//! - the browser runs in an `isolated` or `dedicated` profile, and no launch argument names a
//!   remote-debugging or shared-profile flag beside it. `shared`, `remote-debugging` and an
//!   unknown profile are never quiet.
//!
//! The function decides from facts alone. It never grants, saves or answers anything, and it
//! never lowers a stricter action the user configured.

use guard_contracts::{BrowserMcpArtifactV1, BrowserProfileModeV1};
use serde_json::Value;
use url::Url;

use crate::browser_guard_origin::{daemon_port_possible, loopback_port};
use crate::browser_mcp_intent::{browser_risk_facts, BrowserRiskFacts};
use crate::mcp_tool_risk::evaluate_tool_risk;
use crate::pretool::conventional_dev_port;
use crate::pretool::curl_reads::url_secrets::carries_secret;
use crate::pretool::curl_reads::LOCAL_ADMIN_PORTS;

/// The risk categories a quiet action may carry. Anything else Guard flagged keeps its review.
/// A high-stakes step on a loopback development origin stays quiet: the app is the developer's
/// own, and no real payment, account or install sits behind it (PRD B3, D10). The same holds for
/// a test password typed there.
const ROUTINE: [&str; 5] = [
    "browser_navigation",
    "browser_inspection",
    "browser_interaction",
    "browser_high_stakes_step",
    "browser_typed_secret",
];

/// Where an artifact carries the page its driver reported.
const CURRENT_PAGE: &str = "browser_current_page_url";

/// The facts the quiet set decides from.
pub(crate) struct LoopbackQuietFacts<'a> {
    pub categories: &'a [String],
    pub target: Option<&'a str>,
    pub profile: BrowserProfileModeV1,
    /// A launch argument names a remote-debugging or shared-profile flag.
    pub debugging_or_shared_launch: bool,
}

/// Whether the action these facts describe is in the loopback development quiet set.
pub(crate) fn loopback_dev_quiet(facts: &LoopbackQuietFacts<'_>) -> bool {
    if facts.debugging_or_shared_launch
        || !matches!(
            facts.profile,
            BrowserProfileModeV1::Isolated | BrowserProfileModeV1::Dedicated
        )
    {
        return false;
    }
    if facts.categories.is_empty()
        || !facts
            .categories
            .iter()
            .all(|category| ROUTINE.contains(&category.as_str()))
    {
        return false;
    }
    facts.target.is_some_and(loopback_dev_url)
}

/// Whether a call is in the quiet set. One that names no address, such as a click, is judged as if
/// the driver had reported `page`, so what that page adds to its risk counts too.
pub(crate) fn quiet_call(
    facts: &BrowserRiskFacts,
    artifact: &BrowserMcpArtifactV1,
    arguments: &Value,
    categories: &[String],
    page: Option<&str>,
) -> bool {
    let quiet = |facts: &BrowserRiskFacts, categories: &[String]| {
        loopback_dev_quiet(&LoopbackQuietFacts {
            categories,
            target: facts.destination.as_deref(),
            profile: facts.profile,
            debugging_or_shared_launch: facts.debugging_or_shared_launch,
        })
    };
    if facts.destination.is_some() || artifact.metadata.contains_key(CURRENT_PAGE) {
        return quiet(facts, categories);
    }
    let Some(page) = page.filter(|page| loopback_dev_url(page)) else {
        return false;
    };
    let mut placed = artifact.clone();
    placed.metadata.insert(CURRENT_PAGE.to_owned(), page.into());
    let (Some(facts), Ok(on_page)) = (
        browser_risk_facts(&placed, arguments),
        evaluate_tool_risk(&placed, arguments),
    ) else {
        return false;
    };
    quiet(&facts, categories) && quiet(&facts, &on_page)
}

/// Whether `target` is a plain page address on a loopback development server.
pub(crate) fn loopback_dev_url(target: &str) -> bool {
    let Ok(url) = Url::parse(target.trim()) else {
        return false;
    };
    if !matches!(url.scheme(), "http" | "https")
        || !url.username().is_empty()
        || url.password().is_some()
        || carries_secret(&url)
    {
        return false;
    }
    let Some((true, port)) = loopback_port(target) else {
        return false;
    };
    conventional_dev_port(port) && !LOCAL_ADMIN_PORTS.contains(&port) && !daemon_port_possible(port)
}

#[cfg(test)]
#[path = "browser_loopback_quiet_tests.rs"]
mod tests;
