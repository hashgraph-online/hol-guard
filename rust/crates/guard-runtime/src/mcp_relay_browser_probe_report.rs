//! BP-T057: the page a page probe's answer reports.
//!
//! A probe is the one fixed, read-only call a first-party profile declares (`pageProbe`), sent by
//! the relay itself, never by the agent. Its answer is read the way any driver report is read
//! first (`reported_page_url`). Drivers that have no `Page state` report answer their own
//! read-only page call in one of three shapes, and only a probe's answer is read in these:
//!
//! - **Bare URL**: the whole answer is one text item holding one URL, as a "get URL" tool answers
//!   (Browserbase's `browserbase_stagehand_get_url`).
//! - **JSON state**: the whole answer is one text item holding a JSON object whose top-level `url`
//!   is a string (Browser Use's `browser_get_state`). Page text in that object sits in escaped
//!   nested strings, so it cannot add a top-level key.
//! - **Leading list**: a `- Page URL: <url>` line before the first fence or heading, the list a
//!   snapshot opens with (Browser MCP's `browser_snapshot`). Every `Page URL:` line outside a fence
//!   anywhere in the text has to name that same URL, so page text that breaks out of the snapshot
//!   fence to name another page leaves the page unknown. The text also has to pass the fence and
//!   heading checks every report passes.
//!
//! An ordinary call's answer is never read in these shapes: a tool that prints page text (a
//! console dump, an extraction) could answer with nothing but a URL the page chose.

use serde_json::Value;

use crate::browser_page_scope::web_page_origin;
use crate::mcp_relay_browser_page::{
    fence_marker, heading_title, labelled_url, report_urls, reported_page_url, MAX_PAGE_URL_CHARS,
};

/// The page a browser Guard starts on. It names no site, so no site grant covers it.
pub(crate) const BLANK_PAGE: &str = "about:blank";

/// Whether `url` names the blank page a browser starts on.
pub(crate) fn is_blank_page(url: &str) -> bool {
    url.trim().eq_ignore_ascii_case(BLANK_PAGE)
}

/// Whether a probe's `response` reports the session's page as the blank page and nothing else.
///
/// Guard starts the browser on `about:blank`, and both ordinary reports and probe reports name
/// only web pages, so a session that has not navigated yet would otherwise stay unknown for ever
/// and a local-only session could never start. Every address the answer names has to be the blank
/// page: an answer that names another page, an error, or text that cannot be trusted leaves the
/// page unknown.
pub(crate) fn probed_blank_source(response: &Value) -> bool {
    let Some(result) = response.get("result") else {
        return false;
    };
    if result.get("isError").and_then(Value::as_bool) == Some(true) {
        return false;
    }
    let mut named = false;
    if let Some(structured) = result.get("structuredContent") {
        for key in ["pageUrl", "page_url"] {
            match structured.get(key).and_then(Value::as_str) {
                Some(url) if is_blank_page(url) => named = true,
                Some(_) => return false,
                None => {}
            }
        }
    }
    let content = result.get("content").and_then(Value::as_array);
    for item in content.into_iter().flatten() {
        if item.get("type").and_then(Value::as_str) != Some("text") {
            continue;
        }
        let Some(text) = item.get("text").and_then(Value::as_str) else {
            continue;
        };
        let Some(urls) = report_urls(text) else {
            return false;
        };
        for url in urls.iter().chain(unfenced_urls(text).iter().map(|(_, url)| url)) {
            if !is_blank_page(url) {
                return false;
            }
            named = true;
        }
    }
    if named {
        return true;
    }
    // A driver with no report at all answers its probe in one of the probe-only shapes.
    let Some([item]) = content.map(Vec::as_slice) else {
        return false;
    };
    if item.get("type").and_then(Value::as_str) != Some("text") {
        return false;
    }
    let Some(text) = item.get("text").and_then(Value::as_str) else {
        return false;
    };
    if is_blank_page(text) {
        return true;
    }
    json_state_url(text).is_some_and(|url| is_blank_page(&url))
        || leading_list_url(text).is_some_and(is_blank_page)
}

/// The one page URL a probe's `response` reports, or `None`.
pub(crate) fn probed_page_url(response: &Value) -> Option<String> {
    if let Some(url) = reported_page_url(response) {
        // A leading `Page URL:` line has to agree with the report: page text can close the
        // snapshot fence and add a report section naming another site.
        return leads_agree(response, &url).then_some(url);
    }
    // A report that names a page but was rejected (two different URLs, or one that is not a web
    // page) leaves the page unknown: only a probe answer with no report at all is read below.
    if names_a_report(response) {
        return None;
    }
    let result = response.get("result")?;
    if result.get("isError").and_then(Value::as_bool) == Some(true) {
        return None;
    }
    let content = result.get("content").and_then(Value::as_array)?;
    let [item] = content.as_slice() else {
        return None;
    };
    if item.get("type").and_then(Value::as_str) != Some("text") {
        return None;
    }
    let text = item.get("text").and_then(Value::as_str)?;
    bare_url(text)
        .or_else(|| json_state_url(text).filter(|url| is_page_url(url)))
        .or_else(|| {
            leading_list_url(text)
                .filter(|url| is_page_url(url))
                .map(str::to_owned)
        })
}

/// Whether `response` puts any URL in a driver report position: a `pageUrl` or `page_url` key in
/// `structuredContent`, or a report section in a text item.
fn names_a_report(response: &Value) -> bool {
    let structured = response
        .pointer("/result/structuredContent")
        .and_then(Value::as_object)
        .is_some_and(|structured| {
            structured.contains_key("pageUrl") || structured.contains_key("page_url")
        });
    structured
        || response
            .pointer("/result/content")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|item| item.get("text").and_then(Value::as_str))
            .any(|text| report_urls(text).is_some_and(|urls| !urls.is_empty()))
}

fn is_page_url(url: &str) -> bool {
    url.len() <= MAX_PAGE_URL_CHARS
        && !url.chars().any(char::is_whitespace)
        && web_page_origin(url).is_some()
}

/// Whether every `Page URL:` line outside a fence, in every text item, names `url`.
fn leads_agree(response: &Value, url: &str) -> bool {
    let texts = response
        .pointer("/result/content")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|item| item.get("type").and_then(Value::as_str) == Some("text"))
        .filter_map(|item| item.get("text").and_then(Value::as_str));
    texts
        .into_iter()
        .all(|text| unfenced_urls(text).iter().all(|(_, line)| *line == url))
}

/// Every `Page URL:` line outside a fence, each with whether it sits before the first fence or
/// heading.
pub(crate) fn unfenced_urls(text: &str) -> Vec<(bool, &str)> {
    let mut urls = Vec::new();
    let mut in_lead = true;
    let mut fence: Option<(char, usize)> = None;
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some((marker, run)) = fence_marker(trimmed) {
            in_lead = false;
            match fence {
                None => fence = Some((marker, run)),
                Some((open, length))
                    if marker == open
                        && run >= length
                        && trimmed[run * marker.len_utf8()..].trim().is_empty() =>
                {
                    fence = None;
                }
                Some(_) => {}
            }
            continue;
        }
        if fence.is_some() {
            continue;
        }
        if heading_title(trimmed).is_some() {
            in_lead = false;
            continue;
        }
        if let Some(url) = labelled_url(trimmed) {
            urls.push((in_lead, url));
        }
    }
    urls
}

/// The whole text as one web page URL.
fn bare_url(text: &str) -> Option<String> {
    let text = text.trim();
    is_page_url(text).then(|| text.to_owned())
}

/// The top-level `url` of a JSON object text.
fn json_state_url(text: &str) -> Option<String> {
    let trimmed = text.trim();
    if !trimmed.starts_with('{') {
        return None;
    }
    let state: Value = serde_json::from_str(trimmed).ok()?;
    state.get("url")?.as_str().map(str::to_owned)
}

/// The `Page URL:` line of the list a snapshot opens with, when every such line outside a fence
/// names the same URL.
fn leading_list_url(text: &str) -> Option<&str> {
    report_urls(text)?;
    let urls = unfenced_urls(text);
    let (lead, first) = *urls.first()?;
    (lead && urls.iter().all(|(_, url)| *url == first)).then_some(first)
}

#[cfg(test)]
#[path = "mcp_relay_browser_probe_report_tests.rs"]
mod tests;
