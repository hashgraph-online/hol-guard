//! First-party browser driver profiles shipped with Guard.
//!
//! The Chrome DevTools MCP, Playwright MCP, Puppeteer MCP, Browser MCP, computer-use, Browserbase
//! (Stagehand), browser-use, Claude in Chrome, Claude desktop Browser pane and harness built-in
//! browser tool lists live in `contributions/browser-drivers/` as ordinary driver profiles. They compile once, with the same compiler and limits as a contributed profile,
//! and replace the hand-kept operation tables that used to sit in `browser_mcp_patterns.rs`. Server-name detection and the generic operation-name
//! fallback for other browser servers stay native.

use std::sync::OnceLock;

use sha2::{Digest, Sha256};

use guard_contracts::{BrowserIntentV1, BrowserProfileModeV1, BrowserVerbV1};

use crate::browser_driver_compile::{
    compile_browser_driver_set, BrowserDriverOrigin, CompiledBrowserDriverV1, CompiledBrowserToolV1,
};

pub const CHROME_DEVTOOLS_DRIVER_ID: &str = "browser.chrome-devtools-mcp";
pub const PLAYWRIGHT_DRIVER_ID: &str = "browser.playwright-mcp";
pub const PUPPETEER_DRIVER_ID: &str = "browser.puppeteer-mcp";
pub const BROWSERMCP_DRIVER_ID: &str = "browser.browsermcp";
pub const COMPUTER_USE_DRIVER_ID: &str = "browser.computer-use";
pub const BROWSERBASE_DRIVER_ID: &str = "browser.browserbase";
pub const BROWSER_USE_DRIVER_ID: &str = "browser.browser-use";
/// The Claude extension in the user's own Chrome.
pub const CLAUDE_IN_CHROME_DRIVER_ID: &str = "browser.claude-in-chrome";
/// The browser pane inside the Claude desktop app.
pub const CLAUDE_BROWSER_PANE_DRIVER_ID: &str = "browser.claude-browser-pane";
pub const HARNESS_BUILTINS_DRIVER_ID: &str = "browser.harness-builtins";
/// The protocol relay (ADR 0017) presents each relayed command as this profile's one tool.
pub const CDP_RELAY_DRIVER_ID: &str = "browser.cdp-relay";

const CHROME_DEVTOOLS: &str =
    include_str!("../../../../contributions/browser-drivers/browser.chrome-devtools-mcp.json");
const PLAYWRIGHT: &str =
    include_str!("../../../../contributions/browser-drivers/browser.playwright-mcp.json");
const PUPPETEER: &str =
    include_str!("../../../../contributions/browser-drivers/browser.puppeteer-mcp.json");
const BROWSERMCP: &str =
    include_str!("../../../../contributions/browser-drivers/browser.browsermcp.json");
const COMPUTER_USE: &str =
    include_str!("../../../../contributions/browser-drivers/browser.computer-use.json");
const BROWSERBASE: &str =
    include_str!("../../../../contributions/browser-drivers/browser.browserbase.json");
const BROWSER_USE: &str =
    include_str!("../../../../contributions/browser-drivers/browser.browser-use.json");
const CLAUDE_IN_CHROME: &str =
    include_str!("../../../../contributions/browser-drivers/browser.claude-in-chrome.json");
const CLAUDE_BROWSER_PANE: &str =
    include_str!("../../../../contributions/browser-drivers/browser.claude-browser-pane.json");
const HARNESS_BUILTINS: &str =
    include_str!("../../../../contributions/browser-drivers/browser.harness-builtins.json");
const CDP_RELAY: &str =
    include_str!("../../../../contributions/browser-drivers/browser.cdp-relay.json");

/// The publisher first-party profiles name. Only first-party profiles are compiled against it.
const FIRST_PARTY_PUBLISHERS: &[&str] = &["HOL Guard"];

/// The compiled first-party profiles. The files ship in this crate, so a compile failure is a
/// build defect that the tests catch; at run time it leaves the table empty and the generic
/// operation-name fallback applies.
pub fn first_party_browser_drivers() -> &'static [CompiledBrowserDriverV1] {
    static DRIVERS: OnceLock<Vec<CompiledBrowserDriverV1>> = OnceLock::new();
    DRIVERS.get_or_init(|| compile_first_party().unwrap_or_default())
}

/// Each shipped profile with the id it declares.
const SOURCES: [(&str, &str); 11] = [
    (CHROME_DEVTOOLS_DRIVER_ID, CHROME_DEVTOOLS),
    (PLAYWRIGHT_DRIVER_ID, PLAYWRIGHT),
    (PUPPETEER_DRIVER_ID, PUPPETEER),
    (BROWSERMCP_DRIVER_ID, BROWSERMCP),
    (COMPUTER_USE_DRIVER_ID, COMPUTER_USE),
    (BROWSERBASE_DRIVER_ID, BROWSERBASE),
    (BROWSER_USE_DRIVER_ID, BROWSER_USE),
    (CLAUDE_IN_CHROME_DRIVER_ID, CLAUDE_IN_CHROME),
    (CLAUDE_BROWSER_PANE_DRIVER_ID, CLAUDE_BROWSER_PANE),
    (HARNESS_BUILTINS_DRIVER_ID, HARNESS_BUILTINS),
    (CDP_RELAY_DRIVER_ID, CDP_RELAY),
];

pub(crate) fn compile_first_party() -> Result<Vec<CompiledBrowserDriverV1>, String> {
    let sources = SOURCES.map(|(_, source)| (source.as_bytes(), BrowserDriverOrigin::FirstParty));
    compile_browser_driver_set(&sources, FIRST_PARTY_PUBLISHERS)
        .map_err(|error| error.code().to_owned())
}

/// Who runs the browser that `driver_id` drives, when it does not run on this computer.
pub fn first_party_cloud_provider(driver_id: &str) -> Option<&'static str> {
    driver(driver_id)?.cloud_provider.as_deref()
}

/// SHA-256 (lowercase hex) of the shipped profile file for `driver_id`. A changed profile is
/// another driver identity, so browser grants filed under the old one stop matching (ADR 0019).
pub fn first_party_profile_digest(driver_id: &str) -> Option<String> {
    let (_, source) = SOURCES.iter().find(|(id, _)| *id == driver_id)?;
    Some(hex::encode(Sha256::digest(source.as_bytes())))
}

fn driver(id: &str) -> Option<&'static CompiledBrowserDriverV1> {
    first_party_browser_drivers()
        .iter()
        .find(|driver| driver.id == id)
}

/// The first-party profile that claims an MCP server registered under exactly `server`.
pub fn first_party_server_driver(server: &str) -> Option<&'static str> {
    first_party_browser_drivers()
        .iter()
        .find(|driver| {
            driver
                .matches
                .mcp_server_names
                .iter()
                .any(|name| name == server)
        })
        .map(|driver| driver.id.as_str())
}

/// The intent a first-party profile gives `operation`. A tool whose intent depends on an argument,
/// such as computer-use's `computer` and its `action`, takes the most powerful intent among its
/// cases, because this answer is given without the arguments. `None` when the profile does not
/// list the operation.
pub fn first_party_operation_intent(driver_id: &str, operation: &str) -> Option<BrowserIntentV1> {
    match driver(driver_id)?.tools.get(operation)? {
        CompiledBrowserToolV1::Fixed(compiled) => Some(compiled.intent),
        CompiledBrowserToolV1::Discriminated { cases, .. } => cases
            .values()
            .map(|case| case.intent)
            .max_by_key(|intent| intent_power(*intent)),
        CompiledBrowserToolV1::CdpPassthrough { .. } => None,
    }
}

/// The compiled tool `operation` of the first-party profile that claims the server registered as
/// `server`, when that profile lists it.
pub(crate) fn first_party_server_tool(
    server: &str,
    operation: &str,
) -> Option<&'static CompiledBrowserToolV1> {
    let driver = first_party_server_driver(&server.to_lowercase()).and_then(driver)?;
    driver.tools.get(&operation.to_lowercase())
}

impl CompiledBrowserDriverV1 {
    /// The profile this driver's browser runs in, given what its launch arguments read as.
    ///
    /// A driver that always attaches to a shared or remote browser and lists no flag for a fresh
    /// one keeps that browser whatever its arguments say: another driver's `--isolated` can be an
    /// option's value here (`--host --isolated`).
    pub(crate) fn launched_profile(&self, launched: BrowserProfileModeV1) -> BrowserProfileModeV1 {
        use BrowserProfileModeV1::{Dedicated, Isolated, RemoteDebugging, Shared, Unknown};
        let always_attached = matches!(self.profile_mode_default, Shared | RemoteDebugging)
            && self.profile_flags.isolated.is_empty()
            && self.profile_flags.dedicated.is_empty();
        match launched {
            Unknown => self.profile_mode_default,
            Isolated | Dedicated if always_attached => self.profile_mode_default,
            launched => launched,
        }
    }
}

/// The profile the browser behind `server` runs in when its launch arguments read as `launched`.
/// A driver that always attaches to another browser is never isolated, whatever flag it was given.
pub(crate) fn first_party_isolation(
    server: &str,
    launched: BrowserProfileModeV1,
) -> BrowserProfileModeV1 {
    match first_party_server_driver(&server.to_lowercase()).and_then(driver) {
        Some(driver) if launched == BrowserProfileModeV1::Isolated => {
            driver.launched_profile(launched)
        }
        _ => launched,
    }
}

/// Whether `operation` on the server registered as `server` hands browser work to another agent
/// (`Delegate` or `DelegateRead`, any case of a discriminated tool) on a shared or
/// remote-debugging browser. The launch decides the profile; when it names none, the claiming
/// profile's default does, so a driver that always attaches to a remote browser counts as shared.
/// Such a call asks on every use (PRD B2), so the caller raises its intent there.
pub fn first_party_delegated_on_shared(
    server: &str,
    operation: &str,
    launched: BrowserProfileModeV1,
) -> bool {
    let Some(driver) = first_party_server_driver(&server.to_lowercase()).and_then(driver) else {
        return false;
    };
    let delegated =
        |verb: BrowserVerbV1| matches!(verb, BrowserVerbV1::Delegate | BrowserVerbV1::DelegateRead);
    let delegates = match driver.tools.get(&operation.to_lowercase()) {
        Some(CompiledBrowserToolV1::Fixed(compiled)) => delegated(compiled.verb),
        Some(CompiledBrowserToolV1::Discriminated { cases, .. }) => {
            cases.values().any(|case| delegated(case.verb))
        }
        _ => false,
    };
    delegates
        && matches!(
            driver.launched_profile(launched),
            BrowserProfileModeV1::Shared | BrowserProfileModeV1::RemoteDebugging
        )
}

/// Whether `operation` on the server registered as `server` always hands an acting task to another
/// agent (`Delegate`) on a browser that is neither shared nor remote (BPN-T041a).
pub(crate) fn first_party_delegates_task(
    server: &str,
    operation: &str,
    launched: BrowserProfileModeV1,
) -> bool {
    first_party_server_driver(&server.to_lowercase())
        .and_then(driver)
        .and_then(|driver| driver.tools.get(&operation.to_lowercase()))
        .is_some_and(|tool| {
            matches!(tool, CompiledBrowserToolV1::Fixed(compiled) if compiled.verb == BrowserVerbV1::Delegate)
        })
        && !first_party_delegated_on_shared(server, operation, launched)
}

/// Orders intents by what a call can do, least first.
fn intent_power(intent: BrowserIntentV1) -> u8 {
    match intent {
        BrowserIntentV1::Inspect => 0,
        BrowserIntentV1::Navigation => 1,
        BrowserIntentV1::Interact => 2,
        BrowserIntentV1::Transfer => 3,
        BrowserIntentV1::Privileged => 4,
    }
}

/// Profile mode from launch arguments, using the first-party profiles' flag lists and then the
/// native fallback lists in `browser_launch_args.rs`. A flag matches only as a whole argument or
/// before `=`, so `--isolated-x` is not `--isolated`.
///
/// A flag that attaches to a running browser decides first, then one that drives the user's own
/// browser: an `--isolated` beside either cannot make the browser it attaches to a fresh one. Then
/// isolation, then a dedicated profile directory.
pub fn first_party_profile_mode<'a>(
    arguments: impl Iterator<Item = &'a str> + Clone,
) -> BrowserProfileModeV1 {
    use crate::browser_launch_args::{fallback_profile_mode, flag_name};
    let drivers = first_party_browser_drivers();
    let any = |pick: fn(&CompiledBrowserDriverV1) -> &[String], mode| {
        arguments.clone().map(flag_name).any(|flag| {
            fallback_profile_mode(flag) == Some(mode)
                || drivers
                    .iter()
                    .flat_map(pick)
                    .any(|listed| flag == listed.as_str())
        })
    };
    use BrowserProfileModeV1::{Dedicated, Isolated, RemoteDebugging, Shared, Unknown};
    if any(
        |driver| &driver.profile_flags.remote_debugging,
        RemoteDebugging,
    ) {
        return RemoteDebugging;
    }
    if any(|driver| &driver.profile_flags.shared, Shared) {
        return Shared;
    }
    if any(|driver| &driver.profile_flags.isolated, Isolated) {
        return Isolated;
    }
    if any(|driver| &driver.profile_flags.dedicated, Dedicated) {
        return Dedicated;
    }
    Unknown
}

#[cfg(test)]
#[path = "browser_first_party_drivers_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "browser_class_table_tests.rs"]
mod class_table_tests;
