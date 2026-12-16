//! Contract tolerance for the browser action (Browser Protection Next, BPN-T008).
//!
//! These tests pin how readers of different ages treat a browser action:
//!
//! - A reader that predates a new verb or a new field refuses the action instead of reading it
//!   as something weaker. Adding a verb or a field is therefore a version step for every stored
//!   or relayed copy, and ADR 0026 records the rule.
//! - The current reader decodes an action stored today byte for byte, so a later field must be
//!   optional and left out when empty.

use std::collections::HashSet;

use guard_contracts::*;
use serde_json::{json, Value};

/// An action exactly as the version 2 contract writes it today. Never edit this literal: a
/// change that needs it edited breaks every action already stored.
const FROZEN_V2_ACTION: &str = r#"{"version":2,"driver":{"id":"driver.example-browser","kind":"mcp","identity_hash":null,"trust_class":"first-party"},"session":{"harness":"example-harness","session_ref_digest":null,"profile_mode":"isolated"},"intent":"browser.interact","operation":"browser_click","verb":"click","target":{"origin":"https://shop.example.test","site_group":"example.test","path_prefix":"/cart","is_loopback":false,"is_guard_origin":false,"url_redacted":"https://shop.example.test/cart"},"element":{"role":"button","name_digest":null,"name_preview":"Place order","is_password":false,"is_payment":false,"is_file_input":false},"input":null,"sensitive_surface_flags":[],"cdp":null,"volatile_fields_dropped":[]}"#;

/// Every verb's wire name. A rename breaks grants and policy rules that store the name.
const VERB_WIRE_NAMES: &[(&str, BrowserVerbV1)] = &[
    ("navigate", BrowserVerbV1::Navigate),
    ("read", BrowserVerbV1::Read),
    ("click", BrowserVerbV1::Click),
    ("type", BrowserVerbV1::Type),
    ("key", BrowserVerbV1::Key),
    ("select", BrowserVerbV1::Select),
    ("scroll", BrowserVerbV1::Scroll),
    ("screenshot", BrowserVerbV1::Screenshot),
    ("upload", BrowserVerbV1::Upload),
    ("download", BrowserVerbV1::Download),
    ("evaluate", BrowserVerbV1::Evaluate),
    ("cookie_read", BrowserVerbV1::CookieRead),
    ("cookie_write", BrowserVerbV1::CookieWrite),
    ("storage_read", BrowserVerbV1::StorageRead),
    ("storage_write", BrowserVerbV1::StorageWrite),
    ("intercept", BrowserVerbV1::Intercept),
    ("permission", BrowserVerbV1::Permission),
    ("tab_control", BrowserVerbV1::TabControl),
    ("attach", BrowserVerbV1::Attach),
    ("extension_manage", BrowserVerbV1::ExtensionManage),
    ("profile_manage", BrowserVerbV1::ProfileManage),
    ("authenticator_manage", BrowserVerbV1::AuthenticatorManage),
    ("app_install", BrowserVerbV1::AppInstall),
    ("record", BrowserVerbV1::Record),
    ("emulate", BrowserVerbV1::Emulate),
    ("delegate", BrowserVerbV1::Delegate),
    ("delegate_read", BrowserVerbV1::DelegateRead),
    ("other", BrowserVerbV1::Other),
];

fn frozen() -> Value {
    serde_json::from_str(FROZEN_V2_ACTION).unwrap()
}

#[test]
fn the_current_reader_decodes_a_stored_action_without_change() {
    let action: BrowserActionV2 = serde_json::from_str(FROZEN_V2_ACTION).unwrap();
    assert_eq!(action.verb, BrowserVerbV1::Click);
    assert_eq!(action.validate_shape(), Ok(()));
    assert_eq!(serde_json::to_string(&action).unwrap(), FROZEN_V2_ACTION);
}

#[test]
fn an_older_reader_refuses_a_verb_it_does_not_know() {
    // A verb added later (BPN-T032) reaches this reader as an unknown string. It must not be
    // read as `other` or any weaker verb.
    let mut value = frozen();
    value["verb"] = json!("extension_control");
    assert!(serde_json::from_value::<BrowserActionV2>(value).is_err());
}

#[test]
fn an_older_reader_refuses_a_field_it_does_not_know() {
    // `step_kind` and `site_group` were added after the frozen record, so the test
    // names a field no version of the contract has.
    let mut top = frozen();
    top["future_step_detail"] = json!("sign_in");
    assert!(serde_json::from_value::<BrowserActionV2>(top).is_err());

    let mut nested = frozen();
    nested["element"]["is_consent"] = json!(true);
    assert!(serde_json::from_value::<BrowserActionV2>(nested).is_err());
}

#[test]
fn an_older_reader_refuses_a_newer_version() {
    let mut value = frozen();
    value["version"] = json!(3);
    let action: BrowserActionV2 = serde_json::from_value(value).unwrap();
    assert_eq!(
        action.validate_shape(),
        Err(BrowserActionShapeErrorV1::WrongVersion)
    );
}

/// Arms in `pinned_wire_name`. A new verb fails to compile there; its arm, this count and its row
/// above then change together.
const VERB_COUNT: usize = 28;

/// Each verb's stored name, written out per arm so it does not depend on the table above.
fn pinned_wire_name(verb: BrowserVerbV1) -> &'static str {
    use BrowserVerbV1::*;
    match verb {
        Navigate => "navigate",
        Read => "read",
        Click => "click",
        Type => "type",
        Key => "key",
        Select => "select",
        Scroll => "scroll",
        Screenshot => "screenshot",
        Upload => "upload",
        Download => "download",
        Evaluate => "evaluate",
        CookieRead => "cookie_read",
        CookieWrite => "cookie_write",
        StorageRead => "storage_read",
        StorageWrite => "storage_write",
        Intercept => "intercept",
        Permission => "permission",
        TabControl => "tab_control",
        Attach => "attach",
        ExtensionManage => "extension_manage",
        ProfileManage => "profile_manage",
        AuthenticatorManage => "authenticator_manage",
        AppInstall => "app_install",
        Record => "record",
        Emulate => "emulate",
        Delegate => "delegate",
        DelegateRead => "delegate_read",
        Other => "other",
    }
}

#[test]
fn the_wire_name_table_covers_every_verb_once() {
    assert_eq!(VERB_WIRE_NAMES.len(), VERB_COUNT);
    let verbs: HashSet<_> = VERB_WIRE_NAMES.iter().map(|(_, verb)| *verb).collect();
    let names: HashSet<_> = VERB_WIRE_NAMES.iter().map(|(name, _)| *name).collect();
    assert_eq!(verbs.len(), VERB_COUNT);
    assert_eq!(names.len(), VERB_COUNT);
}

#[test]
fn every_verb_keeps_its_wire_name() {
    for (name, verb) in VERB_WIRE_NAMES {
        assert_eq!(pinned_wire_name(*verb), *name);
        assert_eq!(serde_json::to_value(verb).unwrap(), json!(name));
        assert_eq!(
            serde_json::from_value::<BrowserVerbV1>(json!(name)).unwrap(),
            *verb
        );
    }
}
