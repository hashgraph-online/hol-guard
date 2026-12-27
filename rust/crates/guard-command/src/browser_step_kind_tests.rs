use guard_contracts::{BrowserIntentV1, BrowserStepKindV1};
use serde_json::{json, Value};

use super::{browser_step_kind, name_step_kind, text_names_step};

fn step(operation: &str, arguments: Value, page: Option<&str>) -> Option<BrowserStepKindV1> {
    browser_step_kind(
        BrowserIntentV1::Interact,
        operation,
        |key| arguments.get(key),
        page,
    )
}

#[test]
fn element_names_carry_their_step_kind() {
    use BrowserStepKindV1::*;
    let rows: [(&str, Option<BrowserStepKindV1>); 29] = [
        ("Pay now", Some(Pay)),
        ("Place order", Some(Pay)),
        ("buyNowButton", Some(Pay)),
        ("Subscribe for $9/month", Some(Pay)),
        ("Authorize Example App", Some(GrantAccess)),
        ("Allow access", Some(GrantAccess)),
        ("Change password", Some(SecuritySetting)),
        ("Turn off two-factor authentication", Some(SecuritySetting)),
        ("Disable 2FA", Some(SecuritySetting)),
        ("Disable 2fa", Some(SecuritySetting)),
        ("Turn off MFA", Some(SecuritySetting)),
        ("Remove passkey", Some(SecuritySetting)),
        ("Download backup codes", Some(SecuritySetting)),
        ("Install", Some(Install)),
        ("Add to Chrome", Some(Install)),
        ("Delete repository", Some(Delete)),
        ("Permanently remove", Some(Delete)),
        ("Close account", Some(Delete)),
        ("Send", Some(Send)),
        ("Publish post", Some(Send)),
        ("Sign in", Some(SignIn)),
        ("Log in with email", Some(SignIn)),
        // Words that only contain a step word are not that step.
        ("Payment methods", None),
        ("Paypal", None),
        ("Removed items", None),
        ("Posts", None),
        ("Publishing guide", None),
        ("Search", None),
        ("Next", None),
    ];
    for (name, expected) in rows {
        assert_eq!(name_step_kind(name), expected, "{name}");
    }
}

#[test]
fn a_click_reads_the_element_the_agent_names() {
    let click = step(
        "browser_click",
        json!({"element": "Delete", "ref": "e12"}),
        None,
    );
    assert_eq!(click, Some(BrowserStepKindV1::Delete));
    let plain = step(
        "browser_click",
        json!({"element": "Next page", "ref": "e3"}),
        None,
    );
    assert_eq!(plain, None);
}

#[test]
fn typed_text_is_never_read() {
    let typed = step(
        "browser_type",
        json!({"element": "Comment box", "text": "please delete and pay"}),
        None,
    );
    assert_eq!(typed, None);
}

#[test]
fn a_payment_field_in_a_fill_is_a_payment() {
    let fill = step(
        "browser_fill_form",
        json!({"fields": [
            {"name": "Full name", "type": "textbox", "value": "[REDACTED]"},
            {"name": "Card number", "type": "textbox", "value": "[REDACTED]"},
        ]}),
        None,
    );
    assert_eq!(fill, Some(BrowserStepKindV1::Pay));
    let plain = step(
        "browser_fill_form",
        json!({"fields": [{"name": "Email", "type": "textbox"}]}),
        None,
    );
    assert_eq!(plain, None);
}

#[test]
fn a_consent_or_device_code_page_grants_access() {
    for page in [
        "https://id.example.test/oauth/authorize?client_id=demo",
        "https://id.example.test/login/device",
        "https://id.example.test/activate",
        "https://id.example.test/flow?user_code=ABCD-EFGH",
    ] {
        let click = step("browser_click", json!({"element": "Continue"}), Some(page));
        assert_eq!(click, Some(BrowserStepKindV1::GrantAccess), "{page}");
    }
    let ordinary = step(
        "browser_click",
        json!({"element": "Continue"}),
        Some("https://shop.example.test/cart"),
    );
    assert_eq!(ordinary, None);
}

#[test]
fn pointing_and_reading_take_no_step() {
    let hover = step("browser_hover", json!({"element": "Delete"}), None);
    assert_eq!(hover, None);
    let read = browser_step_kind(
        BrowserIntentV1::Inspect,
        "browser_snapshot",
        |_| None,
        Some("https://id.example.test/oauth/authorize"),
    );
    assert_eq!(read, None);
}

#[test]
fn a_long_element_name_is_cut_at_a_character_boundary() {
    let name = format!("{}Delete", "é".repeat(300));
    assert_eq!(name_step_kind(&name), None);
}

#[test]
fn a_task_names_a_step_however_far_in_it_says_so() {
    let long = "Look at each item on the list. ".repeat(40);
    assert!(!text_names_step(&long));
    assert!(!text_names_step(
        "Find the place where the list names each order"
    ));
    for step in [
        "Then place the order.",
        "Place an express order for it.",
        "Then delete my account.",
        "Fill in the card number.",
    ] {
        assert!(text_names_step(step), "{step}");
        assert!(text_names_step(&format!("{long}{step}")), "{step}");
    }
}
