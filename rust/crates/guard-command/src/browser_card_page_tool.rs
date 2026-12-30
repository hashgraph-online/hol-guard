//! What a card says about a tool the page itself offers.

use guard_contracts::{BrowserCardRequestV1, BrowserProfileModeV1};

/// The headline phrase for a page's own tool.
pub(crate) const PHRASE: &str = "use a tool this page offers";

/// What allowing a page's own tool does, and the label of its lasting answer. None for any other
/// step, and for a page tool that signs in, pays or does another step with words of its own.
pub(crate) fn texts(
    request: &BrowserCardRequestV1,
    site: Option<&str>,
) -> Option<(String, String)> {
    let action = &request.action;
    request.facts.page_tool.as_ref()?;
    if action.step_kind.is_some() || action.secret_kind.is_some() {
        return None;
    }
    // In a browser the person uses too, only the exact step can be saved.
    let own_browser = matches!(
        action.session.profile_mode,
        BrowserProfileModeV1::Isolated | BrowserProfileModeV1::Dedicated
    );
    let always = match site.filter(|_| own_browser) {
        Some(site) => format!("Always allow this page tool on {site}"),
        None => "Always allow this step".to_owned(),
    };
    let allow = "If you allow: the page's own tool runs once. Guard still checks each later step.";
    Some((allow.to_owned(), always))
}
