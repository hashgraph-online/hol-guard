//! The browser-change strict class (Browser Protection Next, PRD C9, BPN-T065).
//!
//! Installing or controlling an extension, switching the browser profile, overriding certificate
//! errors, changing the proxy or the download folder, setting up a passkey authenticator,
//! bypassing a page's content security rules and adding headers to every request change the
//! browser itself, not one page. Every such step carries [`BROWSER_CHANGE_CATEGORY`], on every
//! route: a profile tool by its verb, and a forwarded or relayed protocol command by its method.
//! No site, category or server grant covers the category, so each one asks.
//!
//! A protocol method's verb comes from the method table (`browser_cdp_methods.rs`); this list
//! says which of those methods change the browser. Reading extensions or passkeys is privileged
//! but changes nothing, so it is not in the class.

use guard_contracts::BrowserVerbV1;
use serde_json::Value;

use crate::browser_driver_compile::CompiledBrowserToolV1;

/// The risk category the class adds. No grant covers it.
pub const BROWSER_CHANGE_CATEGORY: &str = "browser_change";

/// Protocol methods that change the browser itself.
pub const BROWSER_CHANGE_METHODS: &[&str] = &[
    // Extension install or control.
    "Extensions.clearStorageItems",
    "Extensions.loadUnpacked",
    "Extensions.removeStorageItems",
    "Extensions.setStorageItems",
    "Extensions.triggerAction",
    "Extensions.uninstall",
    // Profile switch and proxy change: a new browser context can name its own proxy.
    "Target.createBrowserContext",
    // Certificate-error override.
    "Security.handleCertificateError",
    "Security.setIgnoreCertificateErrors",
    "Security.setOverrideCertificateErrors",
    // Download-folder change.
    "Browser.setDownloadBehavior",
    "Page.setDownloadBehavior",
    // Passkey authenticator setup.
    "WebAuthn.addCredential",
    "WebAuthn.addVirtualAuthenticator",
    "WebAuthn.setAutomaticPresenceSimulation",
    "WebAuthn.setCredentialProperties",
    "WebAuthn.setResponseOverrideBits",
    "WebAuthn.setUserVerified",
    // Content-security bypass.
    "Page.setBypassCSP",
    // Extra sign-in headers on every request.
    "Network.setExtraHTTPHeaders",
];

/// Whether the protocol method `Domain.method` changes the browser itself.
pub fn method_changes_browser(method: &str) -> bool {
    BROWSER_CHANGE_METHODS.contains(&method)
}

/// Whether a profile tool of this verb changes the browser itself.
pub fn verb_changes_browser(verb: BrowserVerbV1) -> bool {
    matches!(
        verb,
        BrowserVerbV1::ExtensionManage
            | BrowserVerbV1::ProfileManage
            | BrowserVerbV1::AuthenticatorManage
    )
}

/// Whether a browser call changes the browser itself: a relayed protocol call by its `method`, a
/// driver tool by the verb its first-party profile maps it to.
pub fn call_changes_browser<'a>(
    relayed: bool,
    server: &str,
    operation: &str,
    argument: impl Fn(&str) -> Option<&'a Value>,
) -> bool {
    if relayed {
        return argument("method")
            .and_then(Value::as_str)
            .is_some_and(method_changes_browser);
    }
    first_party_tool_changes_browser(server, operation, argument)
}

/// Whether the first-party profile tool `operation` of the server registered as `server`
/// changes the browser, read with its arguments. A discriminated tool reads its case; when the
/// case is missing or unlisted, any case that changes the browser counts. A protocol passthrough
/// reads the method it forwards; with none, it counts, since it can forward any method.
pub fn first_party_tool_changes_browser<'a>(
    server: &str,
    operation: &str,
    argument: impl Fn(&str) -> Option<&'a Value>,
) -> bool {
    let Some(tool) = crate::browser_first_party_drivers::first_party_server_tool(server, operation)
    else {
        return false;
    };
    if adds_request_headers(&argument) {
        return true;
    }
    match tool {
        CompiledBrowserToolV1::Fixed(compiled) => verb_changes_browser(compiled.verb),
        CompiledBrowserToolV1::Discriminated {
            discriminator,
            cases,
        } => {
            let case = argument(discriminator)
                .and_then(Value::as_str)
                .and_then(|case| cases.get(case));
            match case {
                Some(case) => verb_changes_browser(case.verb),
                None => cases.values().any(|case| verb_changes_browser(case.verb)),
            }
        }
        CompiledBrowserToolV1::CdpPassthrough { method, .. } => method
            .iter()
            .find_map(|pointer| argument(pointer).and_then(Value::as_str))
            .is_none_or(method_changes_browser),
    }
}

/// Tool arguments that add headers to every request a page sends, as an emulation tool may.
const REQUEST_HEADER_ARGUMENTS: &[&str] =
    &["extraHTTPHeaders", "extraHttpHeaders", "extra_http_headers"];

/// Whether the arguments add request headers: a header argument that is not empty.
fn adds_request_headers<'a>(argument: &impl Fn(&str) -> Option<&'a Value>) -> bool {
    REQUEST_HEADER_ARGUMENTS.iter().any(|key| {
        argument(key).is_some_and(|value| match value {
            Value::Object(headers) => !headers.is_empty(),
            Value::Array(headers) => !headers.is_empty(),
            Value::Null => false,
            Value::String(text) => !text.trim().is_empty(),
            _ => true,
        })
    })
}

#[cfg(test)]
#[path = "browser_change_tests.rs"]
mod tests;
