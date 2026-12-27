//! BPN-T054: which protocol commands one allowed browser tool call covers.
//!
//! A driver turns one tool call into dozens of protocol commands: a click in Playwright MCP 0.0.86
//! is 30 of them. The person allowed the click, so these rules say which commands belong to it.
//! They are read only for a browser Guard started for one of the two exact-pinned drivers, whose
//! commands were recorded for every tool the rules name. Anything outside them is decided on its
//! own.
//!
//! - [`is_setup`]: attaching, enabling event domains, start-up emulation and answering requests the
//!   driver already paused. A driver sends these whenever a page opens, so they need no call.
//! - [`covers`]: reading the page and running page scripts belong to any call, on the site the
//!   call was allowed on or the destination it names. A script for every new document needs a
//!   call in flight. Input needs a call that acts, on the site the call was allowed on. A navigation needs the
//!   call's own destination. Cookies, files, storage, permissions and the rest need a call of that
//!   same kind.

use guard_browser_relay::command::CommandFacts;
use guard_browser_relay::targets::origin;
use guard_command::browser_cdp_methods::cdp_method_verb;
use guard_contracts::BrowserVerbV1 as Verb;

/// The page a browser or a new tab opens on.
const BLANK_PAGE: &str = "about:blank";

/// Commands a driver sends to follow a page, with no page content in the answer and nothing done
/// to the page.
const SETUP: &[&str] = &[
    "Audits.enable",
    "Autofill.enable",
    "Autofill.setAddresses",
    "Browser.getVersion",
    "Browser.getWindowForTarget",
    "Browser.setDownloadBehavior",
    "CSS.enable",
    "DOM.enable",
    "Debugger.enable",
    "Debugger.setAsyncCallStackDepth",
    "Debugger.setBlackboxExecutionContexts",
    "Debugger.setBlackboxPatterns",
    "Debugger.setPauseOnExceptions",
    "Debugger.setSkipAllPauses",
    "Emulation.setDeviceMetricsOverride",
    "Emulation.setEmulatedMedia",
    "Emulation.setFocusEmulationEnabled",
    "Emulation.setTouchEmulationEnabled",
    "Emulation.setUserAgentOverride",
    "Fetch.continueRequest",
    "Fetch.disable",
    "Fetch.failRequest",
    "Fetch.fulfillRequest",
    "Inspector.enable",
    "Log.enable",
    "Log.startViolationsReport",
    "Network.enable",
    "Network.setAttachDebugStack",
    "Page.createIsolatedWorld",
    "Page.enable",
    "Page.getFrameTree",
    "Page.getResourceTree",
    "Page.screencastFrameAck",
    "Page.setFontFamilies",
    "Page.setInterceptFileChooserDialog",
    "Page.setLifecycleEventsEnabled",
    "Performance.enable",
    "Profiler.enable",
    "Runtime.enable",
    "Runtime.getIsolateId",
    "Runtime.releaseObject",
    "Runtime.runIfWaitingForDebugger",
    "Storage.getStorageKey",
    "Target.attachToTarget",
    "Target.createBrowserContext",
    "Target.detachFromTarget",
    "Target.disposeBrowserContext",
    "Target.getBrowserContexts",
    "Target.getDevToolsTarget",
    "Target.getTargetInfo",
    "Target.getTargets",
    "Target.setAutoAttach",
    "Target.setDiscoverTargets",
    "WebMCP.enable",
];

/// Commands any call in flight covers on any page: how both drivers find and wait for an
/// element, and the scripts they register for each new document when a page opens. A driver
/// registers those on a page that shows nothing yet, so no site can be checked.
const PAGE_WORK: &[&str] = &[
    "DOM.resolveNode",
    "DOM.scrollIntoViewIfNeeded",
    "IO.close",
    "IO.read",
    "Page.addScriptToEvaluateOnNewDocument",
    "Runtime.addBinding",
];

/// Commands that run script in the page. With the reads, a call covers them only on its own
/// pages ([`on_call_pages`]).
const PAGE_SCRIPTS: &[&str] = &["Runtime.callFunctionOn", "Runtime.evaluate"];

/// What one allowed tool call is about.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CallScope {
    pub(crate) verb: Verb,
    /// The `url` argument as the agent wrote it.
    pub(crate) destination: Option<String>,
    /// The origin of the page the call was allowed on, when it was known.
    pub(crate) origin: Option<String>,
    /// The sites the call moved its page to with an approved load while it ran.
    pub(crate) arrived: Vec<String>,
}

/// Whether the command only sets a page up, so it is forwarded with or without a call.
pub(crate) fn is_setup(facts: &CommandFacts) -> bool {
    if facts.url_bearing {
        return facts.destination.as_deref() == Some(BLANK_PAGE);
    }
    SETUP.contains(&facts.method.as_str())
}

/// Whether the allowed call `scope` covers the command.
pub(crate) fn covers(scope: &CallScope, facts: &CommandFacts) -> bool {
    let method = facts.method.as_str();
    if facts.url_bearing {
        let named = scope.destination.as_deref();
        return facts
            .destination
            .as_deref()
            .zip(named)
            .is_some_and(|(command, call)| same_destination(call, command));
    }
    let row = cdp_method_verb(method);
    if PAGE_WORK.contains(&method) {
        return true;
    }
    if PAGE_SCRIPTS.contains(&method) || (row.classified && row.verb == Verb::Read) {
        // A call whose page move was refused leaves the browser's own error page, which holds no
        // site's content; the driver still reads it to report what the call did.
        return facts.error_page || on_call_pages(scope, facts);
    }
    if method.starts_with("Input.") || method == "DOM.focus" {
        return acts(scope.verb) && on_call_site(scope, facts);
    }
    if row.verb == Verb::Screenshot {
        let captures = scope.verb == Verb::Screenshot
            || (scope.verb == Verb::Download && method == "Page.printToPDF");
        return captures && on_call_site(scope, facts);
    }
    if row.classified && row.verb != Verb::Other && row.verb == scope.verb {
        return true;
    }
    kindred(scope.verb, method)
}

/// Verbs whose tools drive the page with input events.
pub(crate) fn acts(verb: Verb) -> bool {
    matches!(
        verb,
        Verb::Click
            | Verb::Type
            | Verb::Key
            | Verb::Select
            | Verb::Scroll
            | Verb::Upload
            | Verb::Evaluate
    )
}

/// The command acts on the site the call was allowed on. A key or button going up is let through
/// after its first half moved the page; a call whose page was not known names no site to leave.
fn on_call_site(scope: &CallScope, facts: &CommandFacts) -> bool {
    match scope.origin.as_deref() {
        Some(allowed) => facts.input_release || facts.page_site.as_deref() == Some(allowed),
        None => true,
    }
}

/// The command reads or runs script on one of the call's pages: the site it was allowed on, the
/// destination it names, or a site it moved to with an approved load. A page another tab shows,
/// or one a session moved on to unasked, is not one; nor is a page not known yet, when the call
/// was allowed on a known site. While a load is under way, as after a click on a link, the page it
/// leaves and the page it goes to must both be the call's.
fn on_call_pages(scope: &CallScope, facts: &CommandFacts) -> bool {
    let Some(allowed) = scope.origin.as_deref() else {
        return true;
    };
    let named = scope
        .destination
        .as_deref()
        .and_then(|url| origin(&with_scheme(url.trim())));
    let own = |page: &str| {
        page == allowed
            || named.as_deref() == Some(page)
            || scope.arrived.iter().any(|site| site == page)
    };
    match &facts.moving {
        Some((from, to)) => own(from) && own(to),
        None => facts.page_site.as_deref().is_some_and(own),
    }
}

/// Commands that belong to a call of another verb than their row in the protocol table.
fn kindred(verb: Verb, method: &str) -> bool {
    let domain = method.split('.').next().unwrap_or_default();
    match verb {
        Verb::Navigate => matches!(
            method,
            "Page.bringToFront"
                | "Page.close"
                | "Page.handleJavaScriptDialog"
                | "Page.stopLoading"
                | "Target.activateTarget"
                | "Target.closeTarget"
        ),
        Verb::Click => method == "Page.handleJavaScriptDialog",
        Verb::Read => {
            matches!(
                method,
                "Network.getRequestPostData" | "Network.getResponseBody"
            ) || domain == "Tracing"
        }
        Verb::Record => matches!(domain, "HeapProfiler" | "Profiler" | "Tracing"),
        Verb::Screenshot => method == "Emulation.setDefaultBackgroundColorOverride",
        Verb::Emulate => {
            domain == "Emulation"
                || matches!(
                    method,
                    "Browser.setContentsSize"
                        | "Browser.setWindowBounds"
                        | "Network.emulateNetworkConditions"
                        | "Network.emulateNetworkConditionsByRule"
                        | "Network.overrideNetworkState"
                        | "Network.setUserAgentOverride"
                )
        }
        _ => false,
    }
}

/// Whether the driver's `command` URL is the one the `call` names, written the way the drivers
/// write it: a scheme added when the argument had none, an empty path as `/`, and characters a URL
/// cannot hold percent-encoded.
pub(crate) fn same_destination(call: &str, command: &str) -> bool {
    let call = call.trim();
    if call == command {
        return true;
    }
    let full = with_scheme(call);
    matches!((canonical(&full), canonical(command)), (Some(a), Some(b)) if a == b)
}

/// `url` as a driver completes it when the argument names no scheme.
fn with_scheme(url: &str) -> String {
    if url.contains("://") {
        return url.to_owned();
    }
    let opaque = ["about:", "data:", "blob:", "javascript:"];
    let lower = url.to_ascii_lowercase();
    if opaque.iter().any(|scheme| lower.starts_with(scheme)) {
        return url.to_owned();
    }
    let local = ["localhost", "127.0.0.1", "0.0.0.0", "[::1]"];
    if local.iter().any(|host| url.starts_with(host)) {
        return format!("http://{url}");
    }
    format!("https://{url}")
}

/// One spelling of a web URL; `None` for any other URL and for one that names a user.
fn canonical(url: &str) -> Option<String> {
    let site = origin(url)?;
    let (_, rest) = url.split_once("://")?;
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(end);
    if authority.contains('@') {
        return None;
    }
    let slash = if tail.starts_with('/') { "" } else { "/" };
    let mut text = format!("{site}{slash}");
    for byte in tail.bytes() {
        let plain = byte.is_ascii_graphic() && !b"\"<>`{}^|'".contains(&byte);
        if plain {
            text.push(char::from(byte));
        } else {
            text.push_str(&format!("%{byte:02X}"));
        }
    }
    Some(text)
}

#[cfg(test)]
#[path = "browser_relay_call_rules_tests.rs"]
mod tests;
