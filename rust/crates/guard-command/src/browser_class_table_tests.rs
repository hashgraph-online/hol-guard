//! The pinned class table (Browser Protection Next, BPN-T009).
//!
//! One table names the verb of every protocol method in the browser-change strict class and of
//! every first-party profile tool that is still typed `Other`. A profile or method-table edit that
//! changes one of these rows fails here, so a tool cannot be loosened quietly.
//!
//! Each row also names the plan item expected to change it. When that slice lands it updates the
//! row to the verb it ships; a row with no plan item is already in its final class.

use std::collections::BTreeSet;

use guard_contracts::BrowserVerbV1::{self, Download, Intercept, Other, Permission, TabControl};

use crate::browser_cdp_methods::cdp_method_verb;
use crate::browser_driver_compile::CompiledBrowserToolV1;
use crate::browser_first_party_drivers::first_party_browser_drivers;

/// Protocol methods the browser-change strict class names (PRD C9), with today's verb.
const METHOD_TABLE: &[(&str, BrowserVerbV1, &str)] = &[
    ("Extensions.loadUnpacked", Other, "BPN-T037"),
    ("Extensions.uninstall", Other, "BPN-T037"),
    ("WebAuthn.addVirtualAuthenticator", Other, "BPN-T037"),
    ("WebAuthn.addCredential", Other, "BPN-T037"),
    ("Autofill.trigger", Other, "BPN-T037"),
    ("FedCm.selectAccount", Other, "BPN-T037"),
    ("DeviceAccess.selectPrompt", Other, "BPN-T037"),
    ("PWA.install", Other, "BPN-T037"),
    ("ServiceWorker.unregister", Other, "BPN-T037"),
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

/// First-party profile tools typed `Other` today (PRD B1), as `profile tool` or
/// `profile tool#case` for one case of a discriminated tool, with the slice that types them.
const OTHER_TOOLS: &[(&str, &str)] = &[
    ("browser-use browser_exec", "BPN-T036"),
    ("browser-use browser_extract_content", "BPN-T036"),
    ("browser-use browser_feedback", "BPN-T036"),
    ("browser-use browser_login", "BPN-T036"),
    ("browser-use retry_with_browser_use_agent", "BPN-T036"),
    ("browserbase act", "BPN-T036"),
    ("browserbase browserbase_stagehand_act", "BPN-T036"),
    ("browserbase browserbase_stagehand_agent", "BPN-T036"),
    ("browserbase browserbase_stagehand_extract", "BPN-T036"),
    ("browserbase browserbase_stagehand_observe", "BPN-T036"),
    ("browserbase extract", "BPN-T036"),
    ("browserbase observe", "BPN-T036"),
    ("browsermcp browser", "BPN-T036"),
    ("chrome-devtools-mcp configure_webauthn", "BPN-T035"),
    ("chrome-devtools-mcp get_auth_headers", "BPN-T035"),
    ("chrome-devtools-mcp get_network_request", "BPN-T035"),
    ("chrome-devtools-mcp install_extension", "BPN-T035"),
    ("chrome-devtools-mcp install_pwa", "BPN-T035"),
    ("chrome-devtools-mcp manage_extension", "BPN-T035"),
    ("chrome-devtools-mcp manage_profile", "BPN-T035"),
    ("chrome-devtools-mcp manage_session", "BPN-T035"),
    ("chrome-devtools-mcp reload_extension", "BPN-T035"),
    ("chrome-devtools-mcp take_heapsnapshot", "BPN-T035"),
    ("chrome-devtools-mcp trigger_extension_action", "BPN-T035"),
    ("chrome-devtools-mcp uninstall_extension", "BPN-T035"),
    ("chrome-devtools-mcp uninstall_pwa", "BPN-T035"),
    ("harness-builtins browser#act", "BPN-T036"),
    ("harness-builtins browser#dialog", "BPN-T036"),
    ("harness-builtins browser_action#resize", "BPN-T036"),
    ("playwright-mcp browser_auth_headers", "BPN-T034"),
    ("playwright-mcp browser_context_manage", "BPN-T034"),
    ("playwright-mcp browser_emulate_media", "BPN-T034"),
    ("playwright-mcp browser_network_state_set", "BPN-T034"),
    ("playwright-mcp browser_profile_manage", "BPN-T034"),
    ("playwright-mcp browser_resize", "BPN-T034"),
    ("playwright-mcp browser_resume", "BPN-T034"),
    ("playwright-mcp browser_session_manage", "BPN-T034"),
    ("playwright-mcp browser_start_recording", "BPN-T034"),
    ("playwright-mcp browser_start_tracing", "BPN-T034"),
    ("playwright-mcp browser_start_video", "BPN-T034"),
    ("playwright-mcp browser_stop_recording", "BPN-T034"),
    ("playwright-mcp browser_stop_tracing", "BPN-T034"),
    ("playwright-mcp browser_stop_video", "BPN-T034"),
    ("playwright-mcp browser_video_chapter", "BPN-T034"),
    ("playwright-mcp browser_video_hide_actions", "BPN-T034"),
    ("playwright-mcp browser_video_show_actions", "BPN-T034"),
];

/// A profile id without its `browser.` prefix, as the table writes it.
fn short_id(id: &str) -> &str {
    id.strip_prefix("browser.").unwrap_or(id)
}

fn shipped_other_tools() -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    for driver in first_party_browser_drivers() {
        for (name, tool) in &driver.tools {
            match tool {
                CompiledBrowserToolV1::Fixed(operation) if operation.verb == Other => {
                    found.insert(format!("{} {name}", short_id(&driver.id)));
                }
                CompiledBrowserToolV1::Discriminated { cases, .. } => {
                    for (case, operation) in cases {
                        if operation.verb == Other {
                            found.insert(format!("{} {name}#{case}", short_id(&driver.id)));
                        }
                    }
                }
                _ => {}
            }
        }
    }
    found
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
        assert!(slice.starts_with("BPN-T0"), "{slice} is not a plan item");
    }
}
