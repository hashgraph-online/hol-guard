//! BP-T062: the origin a browser call acts on when it names no URL.
//!
//! A call that carries a URL is decided on that destination, which the
//! normalized intent already holds as `target_origin`. A call without one acts
//! on the page the browser shows. When the relay knows that page, the call is
//! scoped to the page's origin, so a site grant for that origin can cover it
//! and a grant for any other origin cannot. No page origin is used, and the
//! call stays without a site, for:
//!
//! - a navigation without a URL (back, forward, reload), whose destination is
//!   not known before it runs;
//! - a URL the intent could not place on an origin, such as a relative link;
//! - a call aimed at a frame, whose origin the page report does not name;
//! - a page that is not an `http` or `https` page (`file://`, an extension
//!   page, a browser settings page), which no site grant names.

use guard_command::browser_frame_scope::frame_scoped;
use guard_command::browser_page_origin::browser_url_origin;
use guard_command::browser_step_kind::STEP_PAGE_KEY;
use serde_json::{Map, Value};

/// `origin_source` on a filed intent whose `target_origin` is the page's.
pub(crate) const PAGE_ORIGIN_SOURCE: &str = "page";
const NAVIGATION_INTENT: &str = "browser.navigation";
/// The page schemes a site grant can name.
const WEB_SCHEMES: [&str; 2] = ["http", "https"];

fn present(intent: &Map<String, Value>, key: &str) -> bool {
    intent
        .get(key)
        .and_then(Value::as_str)
        .is_some_and(|value| !value.trim().is_empty())
}

/// The page origin `intent` acts on, or `None` when it names its own target
/// or the page origin does not apply to it.
pub(crate) fn page_origin(
    intent: &Map<String, Value>,
    arguments: &Map<String, Value>,
    page_url: Option<&str>,
) -> Option<String> {
    if present(intent, "target_origin") || present(intent, "target_url") {
        return None;
    }
    if intent.get("intent").and_then(Value::as_str) == Some(NAVIGATION_INTENT) {
        return None;
    }
    if frame_scoped(arguments) {
        return None;
    }
    web_page_origin(page_url?)
}

/// `metadata` with the page the relay reports, under the key only step detection reads, so a click
/// on a consent page is read on that page. A call aimed at a frame is left alone: the frame may
/// belong to another site, and the page report does not name it. Both the decision and the review
/// row it files go through here, so the step an Always allow is saved under is the step the next
/// call is looked up under.
pub(crate) fn with_step_page(
    metadata: &Map<String, Value>,
    arguments: &Map<String, Value>,
    page_url: Option<&str>,
) -> Map<String, Value> {
    let mut metadata = metadata.clone();
    if let Some(page) = page_url.filter(|page| !page.is_empty()) {
        if !frame_scoped(arguments) {
            metadata.insert(STEP_PAGE_KEY.to_owned(), Value::String(page.to_owned()));
        }
    }
    metadata
}

/// The origin of an `http` or `https` page; any other page names no site.
pub(crate) fn web_page_origin(url: &str) -> Option<String> {
    let origin = browser_url_origin(url)?;
    let (scheme, _) = origin.split_once("://")?;
    WEB_SCHEMES
        .iter()
        .any(|web| scheme.eq_ignore_ascii_case(web))
        .then_some(origin)
}

#[cfg(test)]
#[path = "browser_page_scope_tests.rs"]
mod tests;
