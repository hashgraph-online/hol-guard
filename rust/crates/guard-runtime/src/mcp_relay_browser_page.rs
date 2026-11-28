//! BP-T062: the page a relayed browser session is on.
//!
//! A site grant covers the routine actions of one driver on one origin. A
//! call that names no URL acts on whatever page the browser shows, so the
//! relay follows that page through the driver's own answers: a response that
//! reports the page URL sets it.
//!
//! - While any call is in flight the page is unknown, because that call may
//!   navigate. A call decided then is sent with no page.
//! - A response that reports no page URL, an error, or two different page URLs
//!   leaves the page unknown. Two different URLs mean page content may be
//!   imitating the driver's report, so neither is trusted.
//! - A redirect, a new tab and a tab switch are seen the same way: the next
//!   response names the page the driver is on.
//! - A decided call that is never written changes nothing.
//!
//! Only a known page is sent with a decide request, and only a page with an
//! origin (`about:blank` names none) is known.

use guard_command::browser_page_origin::browser_url_origin;
use serde_json::Value;

/// The longest page URL the relay keeps. A longer one is not a page report.
const MAX_PAGE_URL_CHARS: usize = 4096;
/// The line a Playwright-style driver reports the current page on.
const PAGE_URL_LABEL: &str = "page url:";
/// The marker a DevTools-style driver puts after the selected page's URL.
const SELECTED_MARKER: &str = "[selected]";

/// What the relay knows about the session's page.
#[derive(Debug, Default)]
pub(crate) struct BrowserPage {
    /// The URL the last answered call reported, when it reported exactly one.
    url: Option<String>,
    /// Calls written to the child and not answered yet.
    in_flight: usize,
}

impl BrowserPage {
    /// The page URL a decide request carries: known, and no call in flight.
    pub(crate) fn current(&self) -> Option<&str> {
        (self.in_flight == 0)
            .then_some(self.url.as_deref())
            .flatten()
    }

    /// A decided call is about to be written to the child.
    pub(crate) fn forwarding(&mut self) {
        self.in_flight += 1;
    }

    /// A decided call was not written after all; the page did not change.
    pub(crate) fn not_written(&mut self) {
        self.in_flight = self.in_flight.saturating_sub(1);
    }

    /// The child answered a written call.
    pub(crate) fn answered(&mut self, response: &Value) {
        self.in_flight = self.in_flight.saturating_sub(1);
        self.url = reported_page_url(response);
    }
}

/// The one page URL `response` reports, or `None` when it reports none, more
/// than one, or is an error.
pub(crate) fn reported_page_url(response: &Value) -> Option<String> {
    let result = response.get("result")?;
    if result.get("isError").and_then(Value::as_bool) == Some(true) {
        return None;
    }
    let mut reported: Option<&str> = None;
    let mut urls = Vec::new();
    if let Some(structured) = result.get("structuredContent") {
        for key in ["pageUrl", "page_url"] {
            if let Some(url) = structured.get(key).and_then(Value::as_str) {
                urls.push(url);
            }
        }
    }
    for item in result
        .get("content")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if item.get("type").and_then(Value::as_str) != Some("text") {
            continue;
        }
        let Some(text) = item.get("text").and_then(Value::as_str) else {
            continue;
        };
        urls.extend(text.lines().filter_map(line_url));
    }
    for url in urls {
        match reported {
            None => reported = Some(url),
            Some(seen) if seen == url => {}
            Some(_) => return None,
        }
    }
    reported
        .filter(|url| url.len() <= MAX_PAGE_URL_CHARS && !url.chars().any(char::is_whitespace))
        .filter(|url| browser_url_origin(url).is_some())
        .map(str::to_owned)
}

/// The page URL one report line names: `Page URL: <url>`, or a DevTools page
/// list entry `<index>: <url> [selected]`.
fn line_url(line: &str) -> Option<&str> {
    let line = line.trim().trim_start_matches(['-', '*']).trim();
    if line.len() > PAGE_URL_LABEL.len()
        && line.is_char_boundary(PAGE_URL_LABEL.len())
        && line[..PAGE_URL_LABEL.len()].eq_ignore_ascii_case(PAGE_URL_LABEL)
    {
        return Some(line[PAGE_URL_LABEL.len()..].trim()).filter(|url| !url.is_empty());
    }
    let entry = line.strip_suffix(SELECTED_MARKER)?.trim_end();
    let (index, url) = entry.split_once(':')?;
    (!index.is_empty() && index.bytes().all(|byte| byte.is_ascii_digit()))
        .then(|| url.trim())
        .filter(|url| !url.is_empty())
}

#[cfg(test)]
#[path = "mcp_relay_browser_page_tests.rs"]
mod tests;
