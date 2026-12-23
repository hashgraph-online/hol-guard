use super::{cdp_method_verb, CdpMethodVerb, DOMAIN_ROWS, METHOD_ROWS};
use crate::browser_driver_compile::browser_verb_intent;
use guard_contracts::{BrowserIntentV1, BrowserVerbV1};
use serde_json::Value;
use std::collections::BTreeSet;

fn pinned() -> Value {
    serde_json::from_str(include_str!(
        "../../../../contracts/browser-drivers/cdp-methods.v1.json"
    ))
    .expect("pinned method list parses")
}

fn pinned_methods() -> BTreeSet<String> {
    pinned()["methods"]
        .as_array()
        .expect("methods array")
        .iter()
        .map(|method| method.as_str().expect("method name").to_owned())
        .collect()
}

#[test]
fn the_pinned_list_records_its_upstream_revision_and_digests() {
    let document = pinned();
    assert_eq!(
        document["schema_version"],
        "hol-guard.browser-drivers.cdp-methods.v1"
    );
    let upstream = &document["upstream"];
    assert_eq!(upstream["repository"], "ChromeDevTools/devtools-protocol");
    let revision = upstream["revision"].as_str().expect("revision");
    assert_eq!(revision.len(), 40);
    let files = upstream["files"].as_array().expect("files");
    let paths: Vec<&str> = files
        .iter()
        .map(|file| file["path"].as_str().expect("path"))
        .collect();
    assert_eq!(
        paths,
        ["json/browser_protocol.json", "json/js_protocol.json"]
    );
    for file in files {
        assert_eq!(file["sha256"].as_str().expect("digest").len(), 64);
    }
}

#[test]
fn every_pinned_method_has_a_row() {
    let unmapped: Vec<String> = pinned_methods()
        .into_iter()
        .filter(|method| !cdp_method_verb(method).classified)
        .collect();
    assert!(
        unmapped.is_empty(),
        "methods with no domain or method row: {unmapped:?}"
    );
}

#[test]
fn every_row_names_a_pinned_method_or_domain() {
    let methods = pinned_methods();
    let domains: BTreeSet<&str> = methods
        .iter()
        .filter_map(|method| method.split_once('.').map(|(domain, _)| domain))
        .collect();
    for (method, _) in METHOD_ROWS {
        assert!(methods.contains(*method), "stale method row {method}");
    }
    for (domain, _) in DOMAIN_ROWS {
        assert!(domains.contains(domain), "stale domain row {domain}");
    }
    let listed: BTreeSet<&str> = DOMAIN_ROWS.iter().map(|(domain, _)| *domain).collect();
    assert_eq!(listed.len(), DOMAIN_ROWS.len(), "duplicate domain row");
    let rows: BTreeSet<&str> = METHOD_ROWS.iter().map(|(method, _)| *method).collect();
    assert_eq!(rows.len(), METHOD_ROWS.len(), "duplicate method row");
}

#[test]
fn a_domain_row_is_always_privileged() {
    for (domain, verb) in DOMAIN_ROWS {
        assert_eq!(
            browser_verb_intent(*verb),
            BrowserIntentV1::Privileged,
            "domain row {domain} gives a routine verb"
        );
    }
}

#[test]
fn a_method_row_differs_from_its_domain_row() {
    for (method, verb) in METHOD_ROWS {
        let domain = method.split_once('.').expect("Domain.method").0;
        let row = DOMAIN_ROWS
            .iter()
            .find(|(name, _)| *name == domain)
            .map(|(_, verb)| *verb);
        assert_ne!(row, Some(*verb), "redundant method row {method}");
    }
}

#[test]
fn the_prd_vectors_resolve_to_their_verbs() {
    let verb = |method| cdp_method_verb(method).verb;
    assert_eq!(verb("Page.captureScreenshot"), BrowserVerbV1::Screenshot);
    assert_eq!(verb("Page.navigate"), BrowserVerbV1::Navigate);
    assert_eq!(verb("DOM.getDocument"), BrowserVerbV1::Read);
    assert_eq!(verb("Input.dispatchMouseEvent"), BrowserVerbV1::Click);
    assert_eq!(verb("Input.insertText"), BrowserVerbV1::Type);
    assert_eq!(verb("DOM.setFileInputFiles"), BrowserVerbV1::Upload);
    assert_eq!(verb("Network.getAllCookies"), BrowserVerbV1::CookieRead);
    assert_eq!(verb("Network.setCookie"), BrowserVerbV1::CookieWrite);
    assert_eq!(verb("Runtime.evaluate"), BrowserVerbV1::Evaluate);
    assert_eq!(verb("Fetch.enable"), BrowserVerbV1::Intercept);
    assert_eq!(verb("Target.attachToTarget"), BrowserVerbV1::Attach);
    assert_eq!(verb("Browser.grantPermissions"), BrowserVerbV1::Permission);
    assert_eq!(
        verb("Extensions.loadUnpacked"),
        BrowserVerbV1::ExtensionManage
    );
}

#[test]
fn an_unknown_or_malformed_method_is_unclassified_other() {
    let unclassified = CdpMethodVerb {
        verb: BrowserVerbV1::Other,
        classified: false,
    };
    for method in [
        "",
        "Page",
        "Page.",
        "NewDomain.read",
        "Page.navigate.extra",
        "page.navigate",
    ] {
        assert_eq!(cdp_method_verb(method), unclassified, "{method}");
    }
}

#[test]
fn a_new_method_in_a_known_domain_is_privileged() {
    let resolved = cdp_method_verb("Page.someFutureMethod");
    assert!(resolved.classified);
    assert_eq!(
        browser_verb_intent(resolved.verb),
        BrowserIntentV1::Privileged
    );
}
