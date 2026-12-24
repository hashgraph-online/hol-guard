//! BPN-T066: local addresses reached from the open web, and cloud metadata addresses (PRD C13).
//!
//! A page on the open web can ask an agent to open an address on this computer or its local
//! network: a router, a printer, a development server's admin page. So a navigation to a local or
//! loopback address asks when the session came from a public page:
//!
//! - the page the step leaves is a public page (the driver's reported page, or the page the
//!   relay tracks), or
//! - the session has already opened a public site (the relay's per-session read list,
//!   `browser_read_sites.rs`), sent as [`PUBLIC_PAGE_SEEN_KEY`].
//!
//! A session that only ever opened local pages stays quiet, so the loopback development set
//! (`browser_loopback_quiet.rs`) still settles a coding agent checking its own dev server. Steps on
//! the page already open are not navigations and are not asked about here.
//!
//! A cloud metadata address hands out the machine's cloud credentials, so any browser step that
//! reaches one is [`CLOUD_METADATA_CATEGORY`], whatever page came before. Neither category is
//! covered by a grant (`temporary_mcp_grant.rs`).

use std::net::{Ipv4Addr, Ipv6Addr};

use serde_json::{Map, Value};

use guard_contracts::BrowserSiteAddressFlagV1;
use url::{Host, Url};

/// A local or loopback address opened after a public page in the same session.
pub const LOCAL_AFTER_PUBLIC_CATEGORY: &str = "browser_local_after_public";
/// A cloud metadata address. Always strict.
pub const CLOUD_METADATA_CATEGORY: &str = "browser_cloud_metadata";
/// Artifact metadata the relay sets when the session already opened a public site.
pub const PUBLIC_PAGE_SEEN_KEY: &str = "browser_public_page_seen";

/// Metadata services of the major clouds, by address and by name.
const METADATA_V4: &[Ipv4Addr] = &[
    Ipv4Addr::new(169, 254, 169, 254),
    Ipv4Addr::new(169, 254, 170, 2),
    Ipv4Addr::new(169, 254, 169, 123),
    Ipv4Addr::new(100, 100, 100, 200),
];
const METADATA_V6: &[Ipv6Addr] = &[Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254)];
const METADATA_NAMES: &[&str] = &[
    "metadata",
    "metadata.google.internal",
    "metadata.goog",
    "instance-data",
    "instance-data.ec2.internal",
];

/// Where an address leads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reach {
    /// A site on the open web.
    Public,
    /// This computer or its local network.
    Local,
    /// A cloud metadata service.
    Metadata,
}

/// Where a web address leads, or `None` for an address that is not an `http`, `https`, `ws` or
/// `wss` address with a host.
pub fn reach(url: &str) -> Option<Reach> {
    let url = Url::parse(url.trim()).ok()?;
    if !matches!(url.scheme(), "http" | "https" | "ws" | "wss") {
        return None;
    }
    Some(match url.host()? {
        Host::Ipv4(address) => ipv4_reach(address),
        Host::Ipv6(address) => match address.to_ipv4_mapped() {
            Some(mapped) => ipv4_reach(mapped),
            None if METADATA_V6.contains(&address) => Reach::Metadata,
            None if address.is_loopback() || address.is_unspecified() => Reach::Local,
            None => network_reach(&format!("[{address}]")),
        },
        Host::Domain(name) => {
            let name = name.trim_end_matches('.').to_ascii_lowercase();
            if METADATA_NAMES.contains(&name.as_str()) {
                Reach::Metadata
            } else if name == "localhost" || name.ends_with(".localhost") || !name.contains('.') {
                Reach::Local
            } else {
                network_reach(&name)
            }
        }
    })
}

fn ipv4_reach(address: Ipv4Addr) -> Reach {
    if METADATA_V4.contains(&address) {
        Reach::Metadata
    } else if address.is_loopback() || address.is_unspecified() {
        Reach::Local
    } else {
        network_reach(&address.to_string())
    }
}

fn network_reach(host: &str) -> Reach {
    if crate::browser_card_site::address_flags(host)
        .contains(&BrowserSiteAddressFlagV1::LocalNetwork)
    {
        Reach::Local
    } else {
        Reach::Public
    }
}

/// Whether the classified operation opens a local destination. This reuses
/// the exact same navigation/destination facts as the policy classification.
pub fn opens_local_destination(
    artifact: &guard_contracts::BrowserMcpArtifactV1,
    arguments: &Value,
) -> bool {
    crate::browser_mcp_intent::browser_risk_facts(artifact, arguments)
        .is_some_and(|facts| facts.opens_local_destination)
}

/// The reach category of a browser step, from the page the driver reports (or the relay's step
/// page) and the session's public-site record in the call's metadata.
pub(crate) fn step_reach(
    navigation: bool,
    current_page: Option<&str>,
    destination: Option<&str>,
    metadata: &Map<String, Value>,
) -> Option<&'static str> {
    let from_page = current_page.or_else(|| crate::browser_step_kind::step_page(None, metadata));
    let public_seen = metadata.get(PUBLIC_PAGE_SEEN_KEY).and_then(Value::as_bool) == Some(true);
    reach_category(navigation, from_page, destination, public_seen)
}

/// Whether a step opens its destination: a navigation, or a relayed page load whatever its
/// intent (a `Page.navigate` that posts a form is an interaction, and still loads the page).
pub(crate) fn opens_destination(navigation: bool, relayed_method: Option<&str>) -> bool {
    navigation || relayed_method.is_some_and(|method| URL_LOADS.contains(&method))
}

/// Relayed protocol methods that load an address.
const URL_LOADS: [&str; 2] = ["Page.navigate", "Target.createTarget"];

/// The category a browser step to `destination` adds, if any. `navigation` is whether the step
/// opens `destination` rather than acting on the page already open; `from_page` is the page it
/// leaves; `public_seen` is whether the session already opened a public site.
pub(crate) fn reach_category(
    navigation: bool,
    from_page: Option<&str>,
    destination: Option<&str>,
    public_seen: bool,
) -> Option<&'static str> {
    // A step that acts on the open page (a snapshot, a click) reaches that page, so a metadata
    // page stays strict for every later step on it, not only for the navigation that opened it.
    let on_open_page = !navigation || destination.is_none();
    if on_open_page && from_page.and_then(reach) == Some(Reach::Metadata) {
        return Some(CLOUD_METADATA_CATEGORY);
    }
    match reach(destination?)? {
        Reach::Metadata => Some(CLOUD_METADATA_CATEGORY),
        Reach::Local
            if navigation && (public_seen || from_page.and_then(reach) == Some(Reach::Public)) =>
        {
            Some(LOCAL_AFTER_PUBLIC_CATEGORY)
        }
        _ => None,
    }
}

/// The categories the browser facts name outright: a change to the browser itself (PRD C9), a
/// sign-in file (PRD C11), a strict permission (PRD C7), a typed secret (PRD B4), then a local or
/// metadata address (BPN-T066).
pub(crate) fn named_categories(
    facts: &crate::browser_mcp_intent::BrowserRiskFacts,
) -> Vec<&'static str> {
    let change = facts
        .browser_change
        .then_some(crate::browser_change::BROWSER_CHANGE_CATEGORY);
    let sign_in = facts
        .sign_in_state
        .then_some(crate::browser_sign_in_state::SIGN_IN_STATE_CATEGORY);
    let device = facts
        .device_permission
        .then_some(crate::browser_permission::DEVICE_PERMISSION_CATEGORY);
    let secret = facts
        .secret_kind
        .is_some_and(crate::browser_secret_kind::is_typed)
        .then_some(crate::browser_secret_kind::TYPED_SECRET_CATEGORY);
    change
        .into_iter()
        .chain(sign_in)
        .chain(device)
        .chain(secret)
        .chain(facts.local_reach)
        .collect()
}

#[cfg(test)]
#[path = "browser_local_reach_tests.rs"]
mod tests;
