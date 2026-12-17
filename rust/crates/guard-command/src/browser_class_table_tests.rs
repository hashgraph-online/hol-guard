//! The pinned class table (Browser Protection Next, BPN-T009).
//!
//! One table names the verb of every protocol method in the browser-change strict class, one the
//! verb of every first-party profile tool BPN-T034..T036 typed, and one every tool still typed
//! `Other`. A profile or method-table edit that
//! changes one of these rows fails here, so a tool cannot be loosened quietly.
//!
//! A method row names the plan item expected to change it. When that slice lands it updates the
//! row to the verb it ships and clears the item; a row with no plan item is already typed.

use std::collections::BTreeSet;

use guard_contracts::BrowserIntentV1;
use guard_contracts::BrowserVerbV1::{
    self, AppInstall, AuthenticatorManage, Click, CookieRead, Delegate, DelegateRead, Download,
    Emulate, Evaluate, ExtensionManage, Intercept, Other, Permission, ProfileManage, Record,
    TabControl,
};

use crate::browser_cdp_methods::cdp_method_verb;
use crate::browser_driver_compile::{browser_verb_intent, CompiledBrowserToolV1};
use crate::browser_first_party_drivers::first_party_browser_drivers;

/// Protocol methods the browser-change strict class names (PRD C9), with today's verb.
const METHOD_TABLE: &[(&str, BrowserVerbV1, &str)] = &[
    ("Extensions.loadUnpacked", ExtensionManage, ""),
    ("Extensions.uninstall", ExtensionManage, ""),
    ("WebAuthn.addVirtualAuthenticator", AuthenticatorManage, ""),
    ("WebAuthn.addCredential", AuthenticatorManage, ""),
    ("Autofill.trigger", ProfileManage, ""),
    ("FedCm.selectAccount", AuthenticatorManage, ""),
    ("DeviceAccess.selectPrompt", Permission, ""),
    ("PWA.install", AppInstall, ""),
    ("ServiceWorker.unregister", AppInstall, ""),
    (
        "Security.setIgnoreCertificateErrors",
        Permission,
        "BPN-T065",
    ),
    (
        "Security.setOverrideCertificateErrors",
        Permission,
        "BPN-T065",
    ),
    ("Security.handleCertificateError", Permission, "BPN-T065"),
    ("Page.setBypassCSP", Other, "BPN-T065"),
    ("Network.setExtraHTTPHeaders", Intercept, "BPN-T065"),
    ("Browser.setDownloadBehavior", Download, "BPN-T065"),
    ("Target.createBrowserContext", TabControl, "BPN-T065"),
];

/// First-party profile tools still typed `Other` (PRD B1), as `profile tool` or
/// `profile tool#case` for one case of a discriminated tool, with the slice that types them. A
/// tool stays here only when it cannot change state, move a secret or change the browser.
const OTHER_TOOLS: &[(&str, &str)] = &[
    // A message to the driver's publisher: no verb names it, and it stays privileged.
    ("browser-use browser_feedback", "BPN-T036"),
];

/// First-party profile tools typed by BPN-T034..T036 and T039, with the verb each ships. Typing a
/// tool changes its card text. Only emulation and answering a page dialog are routine, so a site
/// grant covers them (BPN-T039); every other typed tool stays privileged.
const TYPED_TOOLS: &[(&str, BrowserVerbV1)] = &[
    ("playwright-mcp browser_auth_headers", CookieRead),
    ("playwright-mcp browser_context_manage", ProfileManage),
    ("playwright-mcp browser_emulate_media", Emulate),
    ("playwright-mcp browser_network_state_set", Emulate),
    ("playwright-mcp browser_profile_manage", ProfileManage),
    ("playwright-mcp browser_resize", Emulate),
    ("playwright-mcp browser_resume", Evaluate),
    ("playwright-mcp browser_session_manage", ProfileManage),
    ("playwright-mcp browser_start_recording", Record),
    ("playwright-mcp browser_start_tracing", Record),
    ("playwright-mcp browser_start_video", Record),
    ("playwright-mcp browser_stop_recording", Record),
    ("playwright-mcp browser_stop_tracing", Record),
    ("playwright-mcp browser_stop_video", Record),
    ("playwright-mcp browser_video_chapter", Record),
    ("playwright-mcp browser_video_hide_actions", Record),
    ("playwright-mcp browser_video_show_actions", Record),
    (
        "chrome-devtools-mcp configure_webauthn",
        AuthenticatorManage,
    ),
    ("chrome-devtools-mcp emulate", Emulate),
    ("chrome-devtools-mcp get_auth_headers", CookieRead),
    ("chrome-devtools-mcp get_network_request", Intercept),
    ("chrome-devtools-mcp install_extension", ExtensionManage),
    ("chrome-devtools-mcp install_pwa", AppInstall),
    ("chrome-devtools-mcp manage_extension", ExtensionManage),
    ("chrome-devtools-mcp manage_profile", ProfileManage),
    ("chrome-devtools-mcp manage_session", ProfileManage),
    ("chrome-devtools-mcp reload_extension", ExtensionManage),
    ("chrome-devtools-mcp resize_page", Emulate),
    ("chrome-devtools-mcp take_heapsnapshot", Record),
    (
        "chrome-devtools-mcp trigger_extension_action",
        ExtensionManage,
    ),
    ("chrome-devtools-mcp uninstall_extension", ExtensionManage),
    ("chrome-devtools-mcp uninstall_pwa", AppInstall),
    ("browser-use browser_exec", Evaluate),
    ("browser-use browser_extract_content", DelegateRead),
    ("browser-use browser_login", ProfileManage),
    ("browser-use retry_with_browser_use_agent", Delegate),
    ("browserbase act", Delegate),
    ("browserbase browserbase_stagehand_act", Delegate),
    ("browserbase browserbase_stagehand_agent", Delegate),
    ("browserbase browserbase_stagehand_extract", DelegateRead),
    ("browserbase browserbase_stagehand_observe", DelegateRead),
    ("browserbase extract", DelegateRead),
    ("browserbase observe", DelegateRead),
    ("browsermcp browser", Evaluate),
    ("harness-builtins browser#act", Delegate),
    ("harness-builtins browser#dialog", Click),
    ("harness-builtins browser_action#resize", Emulate),
];

/// A profile id without its `browser.` prefix, as the table writes it.
fn short_id(id: &str) -> &str {
    id.strip_prefix("browser.").unwrap_or(id)
}

fn shipped_tools() -> Vec<(String, BrowserVerbV1, BrowserIntentV1)> {
    let mut found = Vec::new();
    for driver in first_party_browser_drivers() {
        for (name, tool) in &driver.tools {
            match tool {
                CompiledBrowserToolV1::Fixed(operation) => found.push((
                    format!("{} {name}", short_id(&driver.id)),
                    operation.verb,
                    operation.intent,
                )),
                CompiledBrowserToolV1::Discriminated { cases, .. } => {
                    for (case, operation) in cases {
                        found.push((
                            format!("{} {name}#{case}", short_id(&driver.id)),
                            operation.verb,
                            operation.intent,
                        ));
                    }
                }
                _ => {}
            }
        }
    }
    found
}

fn shipped_other_tools() -> BTreeSet<String> {
    shipped_tools()
        .into_iter()
        .filter(|(_, verb, _)| *verb == Other)
        .map(|(tool, _, _)| tool)
        .collect()
}

#[test]
fn every_strict_class_protocol_method_keeps_its_pinned_verb() {
    for (method, verb, slice) in METHOD_TABLE {
        let resolved = cdp_method_verb(method);
        assert!(resolved.classified, "{method} has no table row");
        assert_eq!(
            resolved.verb, *verb,
            "{method} changed verb; update this row in the slice that changes it ({slice})"
        );
    }
}

#[test]
fn the_tools_still_typed_other_are_exactly_the_pinned_list() {
    let pinned: BTreeSet<String> = OTHER_TOOLS
        .iter()
        .map(|(tool, _)| (*tool).to_owned())
        .collect();
    assert_eq!(pinned.len(), OTHER_TOOLS.len(), "a tool is listed twice");
    let shipped = shipped_other_tools();
    let added: Vec<&String> = shipped.difference(&pinned).collect();
    let typed: Vec<&String> = pinned.difference(&shipped).collect();
    assert!(
        added.is_empty(),
        "tools newly typed Other need a written reason and a row here: {added:?}"
    );
    assert!(
        typed.is_empty(),
        "tools no longer typed Other: remove their rows here: {typed:?}"
    );
}

#[test]
fn every_pinned_row_names_the_plan_item_that_changes_it() {
    let slices = METHOD_TABLE
        .iter()
        .map(|(_, _, slice)| *slice)
        .chain(OTHER_TOOLS.iter().map(|(_, slice)| *slice));
    for slice in slices {
        assert!(
            slice.is_empty() || slice.starts_with("BPN-T0"),
            "{slice} is not a plan item"
        );
    }
    for (method, verb, slice) in METHOD_TABLE {
        assert!(
            !slice.is_empty() || *verb != Other,
            "{method} is still Other but names no plan item"
        );
    }
}

#[test]
fn every_typed_tool_ships_its_verb_and_intent() {
    let shipped = shipped_tools();
    let typed: BTreeSet<&str> = TYPED_TOOLS.iter().map(|(tool, _)| *tool).collect();
    assert_eq!(typed.len(), TYPED_TOOLS.len(), "a tool is listed twice");
    for (tool, verb) in TYPED_TOOLS {
        let Some((_, found, intent)) = shipped.iter().find(|(name, _, _)| name == tool) else {
            panic!("{tool} is no longer shipped");
        };
        assert_eq!(found, verb, "{tool}");
        assert_eq!(*intent, browser_verb_intent(*verb), "{tool}");
        // A read-only delegated tool reads like a page read and asks on a shared browser (PRD B2).
        let routine = matches!(verb, Emulate | Click | DelegateRead);
        assert_eq!(
            *intent == BrowserIntentV1::Privileged,
            !routine,
            "{tool}: only emulation, dialog answers and read-only delegation are routine among the typed verbs"
        );
    }
}
