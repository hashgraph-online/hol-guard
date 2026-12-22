//! Privileged browser steps that are routine in a throwaway browser (Browser Protection Next,
//! PRD C10 and C12, BPN-T083 and BPN-T086).
//!
//! Two shapes leave the privileged class, and only for a first-party driver whose launch names
//! an isolated profile and no remote-debugging or shared-profile flag:
//!
//! - **A tiny read-only script.** The whole script reads one part of the page's address, such as
//!   `() => location.href`. It counts as reading the page, so whatever covers a read of that
//!   site covers it. The list holds only properties the browser does not let a page redefine.
//!   `document.title` is not on it: a page can put its own getter there, and reading the title
//!   would then run the page's code.
//! - **A mocked request to a development server.** The rule names one loopback development
//!   address, so nothing it does reaches another site, whichever page is open later. Its reply
//!   is plain data: a script or a page in the reply would run as the development site.
//!
//! The match is on the whole text. Anything longer, or spelled another way, keeps its card.

use guard_contracts::{BrowserProfileModeV1, BrowserSensitiveSurfaceV1, BrowserVerbV1};
use serde_json::Value;

use crate::browser_driver_compile::{CompiledBrowserOperationV1, CompiledBrowserToolV1};
use crate::browser_loopback_quiet::loopback_dev_url;

/// The longest script the quiet list considers.
const MAX_SCRIPT_BYTES: usize = 120;

/// The address, by each name the browser gives it. A page can redefine none of them.
const ADDRESS_ROOTS: [&str; 3] = ["window.location.", "document.location.", "location."];
/// The parts of the address a quiet script may read.
const ADDRESS_PARTS: [&str; 9] = [
    "href", "origin", "protocol", "host", "hostname", "port", "pathname", "search", "hash",
];

/// Arguments that say which requests a mock answers.
const MOCK_ADDRESS_KEYS: [&str; 4] = ["pattern", "url", "urlPattern", "route"];
/// Every other argument a quiet mock may carry. Response headers, another server to forward to
/// and a wider sharing rule are not on the list.
const MOCK_REPLY_KEYS: [&str; 9] = [
    "abort",
    "body",
    "contentType",
    "method",
    "pageId",
    "resourceType",
    "status",
    "times",
    "statusCode",
];

/// The browser a call runs in.
#[derive(Debug, Clone, Copy)]
pub(crate) struct StepBrowser {
    pub profile: BrowserProfileModeV1,
    /// A launch argument names a remote-debugging or shared-profile flag.
    pub debugging_or_shared_launch: bool,
}

impl StepBrowser {
    fn throwaway(self) -> bool {
        self.profile == BrowserProfileModeV1::Isolated && !self.debugging_or_shared_launch
    }
}

fn first_party_step(
    server: &str,
    operation: &str,
    verb: BrowserVerbV1,
) -> Option<&'static CompiledBrowserOperationV1> {
    match crate::browser_first_party_drivers::first_party_server_tool(server, operation)? {
        CompiledBrowserToolV1::Fixed(compiled) if compiled.verb == verb => Some(compiled),
        _ => None,
    }
}

/// Whether the call only runs a tiny script that reads the page's address.
pub(crate) fn reads_address_only<'a>(
    browser: StepBrowser,
    server: &str,
    operation: &str,
    arguments: impl Iterator<Item = (&'a str, &'a Value)>,
) -> bool {
    if !browser.throwaway() {
        return false;
    }
    let Some(step) = first_party_step(server, operation, BrowserVerbV1::Evaluate) else {
        return false;
    };
    let mut quiet = false;
    for (key, value) in arguments.filter(|(_, value)| !value.is_null()) {
        let script = step.pointers.script.iter().any(|pointer| pointer == key);
        // Two scripts, or any argument that is not the script, keep the card.
        if quiet || !script || !value.as_str().is_some_and(is_address_read) {
            return false;
        }
        quiet = true;
    }
    quiet
}

/// `X`, `() => X` or `() => { return X; }`, where `X` is one part of the address.
fn is_address_read(script: &str) -> bool {
    if script.len() > MAX_SCRIPT_BYTES || !script.is_ascii() {
        return false;
    }
    let text = script.trim();
    let expression = match text.strip_prefix("()") {
        None => text.strip_suffix(';').unwrap_or(text),
        Some(rest) => {
            let Some(body) = rest.trim_start().strip_prefix("=>").map(str::trim) else {
                return false;
            };
            match body.strip_prefix('{') {
                None => body,
                Some(block) => {
                    let Some(statement) = block.strip_suffix('}').map(str::trim) else {
                        return false;
                    };
                    // `return` followed by a line break returns nothing, which is harmless.
                    let Some(value) = statement
                        .strip_prefix("return")
                        .filter(|value| value.starts_with(|c: char| c.is_ascii_whitespace()))
                    else {
                        return false;
                    };
                    value.strip_suffix(';').unwrap_or(value)
                }
            }
        }
    };
    let expression = expression.trim();
    ADDRESS_ROOTS
        .iter()
        .find_map(|root| expression.strip_prefix(root))
        .is_some_and(|part| ADDRESS_PARTS.contains(&part))
}

/// Whether the call only mocks requests to one loopback development address, on a page known to be
/// blank or a loopback development page. An unknown page could be any site, so it is not quiet.
pub(crate) fn mocks_dev_server<'a>(
    browser: StepBrowser,
    server: &str,
    operation: &str,
    page: Option<&str>,
    surfaces: &[BrowserSensitiveSurfaceV1],
    arguments: impl Iterator<Item = (&'a str, &'a Value)>,
) -> bool {
    let known_local =
        page.is_some_and(|page| page.trim() == "about:blank" || loopback_dev_url(page));
    if !browser.throwaway()
        || first_party_step(server, operation, BrowserVerbV1::Intercept).is_none()
        || surfaces
            .iter()
            .any(|surface| *surface != BrowserSensitiveSurfaceV1::NetworkIntercept)
        || !known_local
    {
        return false;
    }
    let mut named = false;
    for (key, value) in arguments.filter(|(_, value)| !value.is_null()) {
        if MOCK_ADDRESS_KEYS.contains(&key) {
            if named || !value.as_str().is_some_and(names_dev_server) {
                return false;
            }
            named = true;
        } else if !MOCK_REPLY_KEYS.contains(&key)
            || value.as_str().is_some_and(|text| text.contains("//"))
            || (key == "body" && !inert_body(value))
            || (key == "contentType" && !value.as_str().is_some_and(is_json_type))
        {
            // A reply that names an address could send the page somewhere else.
            return false;
        }
    }
    named
}

/// Whether a mocked reply is data and nothing a page would run: empty, or JSON that holds no
/// markup and no address. Text that is not JSON can be a script whatever type it is sent as.
fn inert_body(body: &Value) -> bool {
    let plain = |text: &str| !text.contains('<') && !text.contains("//");
    let Some(text) = body.as_str() else {
        return plain(&body.to_string());
    };
    // The parsed copy shows what an escape such as `\u003c` stands for.
    text.trim().is_empty()
        || plain(text)
            && serde_json::from_str::<Value>(text).is_ok_and(|parsed| plain(&parsed.to_string()))
}

fn is_json_type(content_type: &str) -> bool {
    let kind = content_type.split(';').next().unwrap_or_default();
    kind.trim().eq_ignore_ascii_case("application/json")
}

/// Whether a request pattern names one loopback development server outright. A pattern with a
/// wildcard before the path could match another site, so it does not.
fn names_dev_server(pattern: &str) -> bool {
    let Some(rest) = pattern
        .strip_prefix("http://")
        .or_else(|| pattern.strip_prefix("https://"))
    else {
        return false;
    };
    let Some((authority, path)) = rest.split_once('/') else {
        return false;
    };
    let plain = !authority.is_empty()
        && authority
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '[' | ']'));
    // `[` outside an IPv6 address is a character class to some matchers.
    let bracketed = authority.contains(['[', ']']) && !authority.starts_with("[::1]:");
    plain && !bracketed && !path.contains('\\') && loopback_dev_url(pattern)
}

#[cfg(test)]
#[path = "browser_quiet_step_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "browser_quiet_decision_tests.rs"]
mod decision_tests;
