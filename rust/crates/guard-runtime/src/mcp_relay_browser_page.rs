//! BP-T062: the page a relayed browser session is on.
//!
//! A site grant covers the routine actions of one driver on one origin. A
//! call that names no URL acts on whatever page the browser shows, so the
//! relay follows that page through the driver's own answers: a response that
//! reports the page URL sets it.
//!
//! - While any call is in flight the page is unknown, because that call may
//!   navigate. A call decided then is sent with no page.
//! - Only the driver's own report positions count: `structuredContent`, the
//!   first `Page URL:` line under a `Page state` heading, and the selected
//!   entry under a `Pages` heading. A matching line anywhere else is page
//!   content (a snapshot, console text) and reports nothing.
//! - A response that reports no page URL, an error, or two different page URLs
//!   leaves the page unknown. Two different URLs mean page content may be
//!   imitating the driver's report, so neither is trusted.
//! - Only an `http` or `https` page is known; no site grant names any other.
//! - A redirect, a new tab and a tab switch are seen the same way: the next
//!   response names the page the driver is on.
//! - A decided call that is never written changes nothing.
//!
//! Only a known page is sent with a decide request, and only a page with an
//! origin (`about:blank` names none) is known. A driver that reports the blank page a browser
//! Guard starts on is kept apart from a driver that reports nothing: the session has not
//! navigated yet, so a local-only session can start from it, and that fact is sent as its own
//! field rather than as a page.

use serde_json::Value;

use crate::browser_page_scope::web_page_origin;
use crate::browser_relay_call_cover::Coverage;
use crate::mcp_relay_browser_probe_report::{
    is_blank_page, probed_blank_source, probed_page_url, unfenced_urls,
};
use crate::provider_script_set::MAX_SCRIPT_HASHES;

/// The longest page URL the relay keeps. A longer one is not a page report.
pub(crate) const MAX_PAGE_URL_CHARS: usize = 4096;
/// The line a Playwright-style driver reports the current page on.
const PAGE_URL_LABEL: &str = "page url:";
/// The marker a DevTools-style driver puts after the selected page's URL.
const SELECTED_MARKER: &str = "[selected]";

/// The page one decide request carries.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct SentPage<'a> {
    pub(crate) url: &'a str,
    /// Read from the page probe just before this decide.
    pub(crate) confirmed: bool,
    /// On a site other than the one a grant last covered in this session.
    pub(crate) left_granted_site: bool,
    /// On a site the session first reached partway through the task.
    pub(crate) reached_mid_task: bool,
    /// BP-T086: the confirmed page's script inventory, when the probe reported one.
    pub(crate) script_hashes: &'a [String],
    /// The site a grant last covered in this session, so the resident can say when a call's site
    /// imitates it (PRD B5).
    pub(crate) granted_origin: Option<&'a str>,
}

/// What the relay knows about the session's page.
#[derive(Debug, Default)]
pub(crate) struct BrowserPage {
    /// The URL the last answered call reported, when it reported exactly one.
    url: Option<String>,
    /// Calls written to the child and not answered yet.
    in_flight: usize,
    /// The URL came from the page probe the relay just sent, for the decide
    /// that asked for it (`mcp_relay_core_probe.rs`). Spent by that decide.
    confirmed: bool,
    /// The origin of the last confirmed page a call was allowed and written
    /// on: the site the user's grant covered.
    granted_origin: Option<String>,
    /// The script inventory the probe reported with the page (BP-T086). Only a confirmed page
    /// carries it, so any other answer clears it.
    script_hashes: Vec<String>,
    /// The page probe answered (or went unanswered) since the last decide, so the decide that
    /// asked for it may not ask again (BP-T057).
    probe_answered: bool,
    /// The last answer reported the session's page as the blank page a browser starts on, which
    /// names no site. Kept apart from an unknown page: a driver that reports `about:blank` says
    /// the session has not navigated yet, which is a source a local-only session can start from.
    blank_source: bool,
    /// This relay started the protocol relay in its own process (managed mode), so an allowed
    /// call's destination covers the driver's command to it (`browser_relay_cover.rs`).
    covering: Coverage,
    /// Every site a page of this session was reported on, oldest first, at most
    /// [`MAX_SEEN_ORIGINS`].
    seen_origins: Vec<String>,
    /// The known page's site was not among `seen_origins` when the session reached it, and the
    /// session had been on another site before.
    reached_mid_task: bool,
}

/// The most sites a session remembers. Past it a new site is not flagged, so the card says less
/// rather than something untrue.
const MAX_SEEN_ORIGINS: usize = 256;

impl BrowserPage {
    /// The page URL a decide request carries: known, and no call in flight.
    pub(crate) fn current(&self) -> Option<&str> {
        (self.in_flight == 0)
            .then_some(self.url.as_deref())
            .flatten()
    }

    /// The page the next decide request carries, if it is known. Spends the
    /// probe's confirmation, as `take_confirmed` does.
    pub(crate) fn for_decide(&mut self) -> Option<SentPage<'_>> {
        let confirmed = self.take_confirmed();
        let left_granted_site = self.left_granted_site();
        let reached_mid_task = self.reached_mid_task();
        let script_hashes: &[String] = if confirmed { &self.script_hashes } else { &[] };
        self.current().map(|url| SentPage {
            url,
            confirmed,
            left_granted_site,
            reached_mid_task,
            script_hashes,
            granted_origin: self.granted_origin.as_deref(),
        })
    }

    /// Whether the next decide may ask for the page probe on a page it does not know (BP-T057):
    /// no page is known, no call is in flight, and the probe has not answered for this call.
    /// Asking spends the probe's answer, so a probe that reported no page is not sent again.
    pub(crate) fn may_probe(&mut self) -> bool {
        let answered = std::mem::take(&mut self.probe_answered);
        !answered && self.in_flight == 0 && self.url.is_none()
    }

    /// Whether the session's source page is the blank page a browser starts on, verified by the
    /// driver's own answer and with no call in flight. It names no site, so it is sent as its own
    /// fact rather than as a page: no site grant covers it, and a local-only session can start
    /// from it.
    pub(crate) fn blank_source(&self) -> bool {
        self.blank_source && self.in_flight == 0
    }

    /// The protocol relay runs in this process, so allowed calls open covers.
    pub(crate) fn cover_protocol_commands(&mut self, coverage: Coverage) {
        self.covering = coverage;
    }

    /// The driver package this server runs when Guard started its browser.
    pub(crate) fn started_package(&self) -> Option<&'static str> {
        match self.covering {
            Coverage::Started(package) => Some(package),
            Coverage::None | Coverage::Named => None,
        }
    }

    /// The allowed call `message` will be written: it opens a cover for its destination, or a
    /// page cover for the known page's origin when it names none, armed only when the call is
    /// written (`browser_relay_cover.rs`).
    pub(crate) fn cover(&self, message: &Value) {
        let Some(call) = crate::browser_relay_cover::call_key(message) else {
            return;
        };
        let params = message.get("params").and_then(Value::as_object);
        let page = self
            .current()
            .and_then(guard_browser_relay::targets::origin);
        let destination = params.and_then(crate::browser_relay_cover::call_destination);
        match (self.covering, params, destination, page) {
            (Coverage::Started(package), Some(params), _, page) => {
                crate::browser_relay_call_cover::open(&call, package, params, page);
            }
            (Coverage::Named, _, Some(url), _) => crate::browser_relay_cover::open(&call, url),
            (Coverage::Named, _, None, Some(origin)) => {
                crate::browser_relay_cover::open_page(&call, &origin);
            }
            _ => {}
        }
    }

    /// The call `message` was answered or not written, so its own cover closes.
    pub(crate) fn uncover(&self, message: &Value) {
        let covering = self.covering != Coverage::None;
        if let Some(call) = crate::browser_relay_cover::call_key(message).filter(|_| covering) {
            crate::browser_relay_cover::close(&call);
        }
    }

    /// A decided call is about to be written to the child.
    pub(crate) fn forwarding(&mut self) {
        self.in_flight += 1;
    }

    /// A call a site grant allowed on the confirmed page `url` is about to be
    /// written, so that page's site is the one the user allowed.
    pub(crate) fn forwarding_on_confirmed(&mut self, url: &str) {
        self.granted_origin = web_page_origin(url);
        self.forwarding();
    }

    /// Whether the known page is on a site other than the one a grant last
    /// covered in this session: the session followed a link or a redirect
    /// away from it (BP-T062). A card shows it as "Outside the site you
    /// allowed".
    pub(crate) fn left_granted_site(&self) -> bool {
        let Some(granted) = self.granted_origin.as_deref() else {
            return false;
        };
        self.current()
            .and_then(web_page_origin)
            .is_some_and(|origin| origin != granted)
    }

    /// Whether the known page is on a site the session first reached partway through the task,
    /// and no grant has covered a call there since. A card shows it as "First visit in this task":
    /// a link or redirect took the session somewhere it had not been, which is how a look-alike
    /// sign-in page arrives. The site the session opened on is never flagged.
    pub(crate) fn reached_mid_task(&self) -> bool {
        let Some(origin) = self.current().and_then(web_page_origin) else {
            return false;
        };
        self.reached_mid_task && self.granted_origin.as_deref() != Some(origin.as_str())
    }

    /// Record the site of the page just reported.
    fn note_site(&mut self) {
        let Some(origin) = self.url.as_deref().and_then(web_page_origin) else {
            return;
        };
        if self.seen_origins.contains(&origin) {
            let last = self.seen_origins.last() == Some(&origin);
            self.reached_mid_task &= last;
            if !last {
                self.seen_origins.retain(|seen| seen != &origin);
                self.seen_origins.push(origin);
            }
            return;
        }
        if self.seen_origins.len() >= MAX_SEEN_ORIGINS {
            self.reached_mid_task = false;
            return;
        }
        self.reached_mid_task = !self.seen_origins.is_empty();
        self.seen_origins.push(origin);
    }

    /// A decided call was not written after all; the page did not change.
    pub(crate) fn not_written(&mut self) {
        self.in_flight = self.in_flight.saturating_sub(1);
    }

    /// The child answered a written call.
    pub(crate) fn answered(&mut self, response: &Value) {
        self.in_flight = self.in_flight.saturating_sub(1);
        self.url = reported_page_url(response);
        self.blank_source = self.url.is_none() && reported_blank_source(response);
        self.confirmed = false;
        self.probe_answered = false;
        self.script_hashes.clear();
        self.note_site();
    }

    /// The page probe answered, or was not answered (`None`). The page is the
    /// one it reports, confirmed for the next decide; a probe that reports no
    /// single page leaves the page unknown. A probe's answer may also report the
    /// page in a shape only a probe is read in (`mcp_relay_browser_probe_report.rs`).
    pub(crate) fn probed(&mut self, response: Option<&Value>) {
        self.url = response.and_then(probed_page_url);
        self.blank_source = self.url.is_none() && response.is_some_and(probed_blank_source);
        self.note_site();
        self.confirmed = self.url.is_some();
        self.probe_answered = true;
        self.script_hashes = match (&self.url, response) {
            (Some(_), Some(response)) => reported_script_hashes(response),
            _ => Vec::new(),
        };
    }

    /// Whether the page the next decide carries was just confirmed. Asking
    /// spends it, so only the decide that asked for the probe carries it.
    pub(crate) fn take_confirmed(&mut self) -> bool {
        std::mem::take(&mut self.confirmed)
    }
}

/// The script inventory a page probe reports in `structuredContent.scriptHashes`: every entry a
/// string, at most [`MAX_SCRIPT_HASHES`] of them, else none. The resident checks each hash before
/// any of them reaches a provider (`provider_script_set.rs`).
fn reported_script_hashes(response: &Value) -> Vec<String> {
    let Some(entries) = response
        .pointer("/result/structuredContent/scriptHashes")
        .and_then(Value::as_array)
    else {
        return Vec::new();
    };
    if entries.len() > MAX_SCRIPT_HASHES {
        return Vec::new();
    }
    entries
        .iter()
        .map(|entry| entry.as_str().map(str::to_owned))
        .collect::<Option<Vec<_>>>()
        .unwrap_or_default()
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
        urls.extend(report_urls(text)?);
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
        .filter(|url| web_page_origin(url).is_some())
        .map(str::to_owned)
}

/// Whether `response` reports the session's page as the blank page a browser starts on, and names
/// no other address. Only the driver's own report positions count, as they do for a reported
/// page, and every `Page URL:` line outside a fence has to agree; an error, an unknown page, or
/// text that cannot be trusted leaves the page unknown. Page text never names the source itself.
pub(crate) fn reported_blank_source(response: &Value) -> bool {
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
        let Some(urls) = report_urls(text) else {
            return false;
        };
        for url in urls {
            if !is_blank_page(url) {
                return false;
            }
            named = true;
        }
        if unfenced_urls(text)
            .iter()
            .any(|(_, url)| !is_blank_page(url))
        {
            return false;
        }
    }
    named
}

/// The driver-owned section of a text report a line sits in.
#[derive(Clone, Copy, PartialEq)]
enum Section {
    /// Anywhere else, including text the page controls.
    Other,
    /// Under a `Page state` (or `Page`) heading, before its first URL line.
    PageState,
    /// Under a `Page state` heading, after its URL line.
    PageStateSeen,
    /// Under a `Pages` heading: the DevTools page list.
    Pages,
}

/// The page URLs a text report names in the driver's own positions: the
/// first `Page URL:` line under a `Page state` heading, and `[selected]`
/// entries under a `Pages` heading. The same line anywhere else, or inside a
/// fenced block (a page snapshot, a console dump), is page content and does
/// not report the page.
///
/// A fence opens on a run of three or more backticks or tildes and closes
/// only on a run of the same character at least as long, with nothing but
/// whitespace after it. `None` when the text cannot be trusted: a fence left
/// open at the end, or more than one `Page state` heading anywhere, fenced or
/// not, since page content may be imitating the driver's report.
pub(crate) fn report_urls(text: &str) -> Option<Vec<&str>> {
    let mut urls = Vec::new();
    let mut section = Section::Other;
    let mut fence: Option<(char, usize)> = None;
    let mut page_state_headings = 0usize;
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some((marker, run)) = fence_marker(trimmed) {
            match fence {
                None => {
                    fence = Some((marker, run));
                    continue;
                }
                Some((open, length))
                    if marker == open
                        && run >= length
                        && trimmed[run * marker.len_utf8()..].trim().is_empty() =>
                {
                    fence = None;
                    continue;
                }
                Some(_) => {}
            }
        }
        let heading = heading_title(trimmed);
        let page_state = heading.is_some_and(|heading| {
            heading.eq_ignore_ascii_case("page state") || heading.eq_ignore_ascii_case("page")
        });
        if page_state {
            page_state_headings += 1;
        }
        if fence.is_some() {
            continue;
        }
        if let Some(heading) = heading {
            section = if page_state {
                Section::PageState
            } else if heading.eq_ignore_ascii_case("pages") {
                Section::Pages
            } else {
                Section::Other
            };
            continue;
        }
        match section {
            Section::PageState => {
                if let Some(url) = labelled_url(trimmed) {
                    urls.push(url);
                    section = Section::PageStateSeen;
                }
            }
            Section::Pages => urls.extend(selected_url(trimmed)),
            Section::PageStateSeen | Section::Other => {}
        }
    }
    (fence.is_none() && page_state_headings <= 1).then_some(urls)
}

/// The marker character and run length of a fence line (three or more
/// backticks or tildes at the start), if it is one.
pub(crate) fn fence_marker(line: &str) -> Option<(char, usize)> {
    let marker = line
        .chars()
        .next()
        .filter(|character| matches!(character, '`' | '~'))?;
    let run = line
        .chars()
        .take_while(|character| *character == marker)
        .count();
    (run >= 3).then_some((marker, run))
}

/// The title of a Markdown heading line (`#` to `####`), if it is one.
pub(crate) fn heading_title(line: &str) -> Option<&str> {
    let level = line.bytes().take_while(|byte| *byte == b'#').count();
    if !(1..=4).contains(&level) {
        return None;
    }
    line[level..].strip_prefix(' ').map(str::trim)
}

/// The URL of a `Page URL: <url>` list line.
pub(crate) fn labelled_url(line: &str) -> Option<&str> {
    let line = line.trim_start_matches(['-', '*']).trim();
    if line.len() <= PAGE_URL_LABEL.len()
        || !line.is_char_boundary(PAGE_URL_LABEL.len())
        || !line[..PAGE_URL_LABEL.len()].eq_ignore_ascii_case(PAGE_URL_LABEL)
    {
        return None;
    }
    Some(line[PAGE_URL_LABEL.len()..].trim()).filter(|url| !url.is_empty())
}

/// The URL of a DevTools page list entry: `<index>: <url> [selected]` for a
/// page with no title, `<index>: <title> (<url>) [selected]` for one with a
/// title. A URL holds no whitespace, so the last ` (` starts it, whatever the
/// page put in its title.
fn selected_url(line: &str) -> Option<&str> {
    let line = line.trim_start_matches(['-', '*']).trim();
    let entry = line.strip_suffix(SELECTED_MARKER)?.trim_end();
    let (index, url) = entry.split_once(':')?;
    if index.is_empty() || !index.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let url = url.trim();
    let url = match url
        .strip_suffix(')')
        .and_then(|titled| titled.rsplit_once(" ("))
    {
        // An untitled opaque URL can hold ` (...)` itself, as
        // `data:text/html, (https://bank.example/)` does, so a "title" that
        // opens with a URL scheme names no page.
        Some((title, _)) if opens_with_scheme(title.trim()) => return None,
        Some((_, url)) => url,
        None => url,
    };
    Some(url).filter(|url| !url.is_empty())
}

/// Whether `text` opens with `<scheme>:` the way a URL does and a title such
/// as `Docs: Setup` does not. A known opaque scheme counts even when a space
/// follows its colon, since an opaque path keeps interior spaces
/// (`data: ,x` or `javascript: void(0)`).
fn opens_with_scheme(text: &str) -> bool {
    let Some((scheme, rest)) = text.split_once(':') else {
        return false;
    };
    let mut bytes = scheme.bytes();
    let well_formed = bytes
        .next()
        .is_some_and(|first| first.is_ascii_alphabetic())
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.'));
    well_formed && (!rest.starts_with(char::is_whitespace) || is_opaque_scheme(scheme))
}

fn is_opaque_scheme(scheme: &str) -> bool {
    const OPAQUE: [&str; 4] = ["blob", "data", "javascript", "vbscript"];
    OPAQUE
        .iter()
        .any(|opaque| scheme.eq_ignore_ascii_case(opaque))
}

#[cfg(test)]
#[path = "mcp_relay_browser_page_tests.rs"]
mod tests;
