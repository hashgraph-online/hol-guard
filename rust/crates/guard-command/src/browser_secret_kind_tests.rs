use guard_contracts::{BrowserIntentV1, BrowserSecretKindV1};
use serde_json::{json, Value};

use super::{browser_secret_kind, protocol_secret_kind, types_into_password_field};
use BrowserSecretKindV1::*;

fn kind(operation: &str, arguments: Value) -> Option<BrowserSecretKindV1> {
    browser_secret_kind(
        BrowserIntentV1::Interact,
        operation,
        |key| arguments.get(key),
        None,
    )
}

#[test]
fn the_field_name_says_which_secret_is_typed() {
    let rows = [
        ("Password", Some(Password)),
        ("newPasswordInput", Some(Password)),
        ("Passphrase", Some(Password)),
        ("One-time code", Some(OneTimeCode)),
        ("One-time password", Some(OneTimeCode)),
        ("otp", Some(OneTimeCode)),
        ("Verification code", Some(OneTimeCode)),
        ("2FA code", Some(OneTimeCode)),
        ("Card number", Some(Payment)),
        ("Security code", Some(Payment)),
        ("cvc", Some(Payment)),
        ("Search", None),
        ("Email", None),
        ("Postal code", None),
        ("Discount code", None),
        ("Card title", None),
    ];
    for (name, expected) in rows {
        assert_eq!(
            kind("browser_type", json!({"element": name, "text": "words"})),
            expected,
            "{name}"
        );
        assert_eq!(
            kind(
                "browser_fill_form",
                json!({"fields": [
                    {"name": "Email", "type": "textbox", "value": "a"},
                    {"name": name, "type": "textbox", "value": "b"},
                ]}),
            ),
            expected,
            "{name} in a form"
        );
    }
}

#[test]
fn a_form_reports_payment_first_then_a_code() {
    let field = |name: &str| json!({"name": name, "value": "x"});
    let form = |names: &[&str]| {
        let fields: Vec<Value> = names.iter().map(|name| field(name)).collect();
        kind("browser_fill_form", json!({"fields": fields}))
    };
    assert_eq!(form(&["Password", "One-time code"]), Some(OneTimeCode));
    assert_eq!(
        form(&["Password", "Card number", "One-time code"]),
        Some(Payment)
    );
}

#[test]
fn the_typed_text_shows_a_card_number_or_a_saved_secret() {
    assert_eq!(
        kind("fill", json!({"uid": "3", "value": "4242 4242 4242 4242"})),
        Some(Payment)
    );
    assert_eq!(
        kind("fill", json!({"uid": "3", "value": "{{guard:shop-login}}"})),
        Some(Password)
    );
    assert_eq!(kind("fill", json!({"uid": "3", "value": "hello"})), None);
}

#[test]
fn a_step_that_types_nothing_moves_no_secret() {
    assert_eq!(
        kind("browser_click", json!({"element": "Password", "ref": "e1"})),
        None
    );
    assert_eq!(
        kind("browser_hover", json!({"element": "Password", "text": "x"})),
        None
    );
    // Accepting a page dialog is a routine step (PRD C8), also when it types an answer.
    assert_eq!(
        kind(
            "browser_handle_dialog",
            json!({"accept": true, "promptText": "blue"})
        ),
        None
    );
    assert_eq!(kind("handle_dialog", json!({"action": "accept"})), None);
    let read = browser_secret_kind(
        BrowserIntentV1::Inspect,
        "browser_wait_for",
        |key| (key == "text").then_some(&Value::Null),
        None,
    );
    assert_eq!(read, None);
}

#[test]
fn sign_in_details_in_an_address_and_a_prompt_answer_count() {
    let opened = |url: &str| {
        browser_secret_kind(
            BrowserIntentV1::Navigation,
            "browser_navigate",
            |_| None,
            Some(url),
        )
    };
    let signed_in = format!("https://{}:{}@shop.example.test/", "sam", "word");
    assert_eq!(opened(&signed_in), Some(SignInDetails));
    assert_eq!(opened("https://shop.example.test/"), None);
    assert_eq!(
        protocol_secret_kind("Fetch.continueWithAuth", None),
        Some(SignInDetails)
    );
    assert_eq!(
        protocol_secret_kind("Page.navigate", Some(&signed_in)),
        Some(SignInDetails)
    );
    assert_eq!(
        protocol_secret_kind("Page.handleJavaScriptDialog", None),
        None
    );
}

#[test]
fn a_secret_at_the_end_of_a_long_form_counts() {
    let mut fields = vec![json!({"name": "Nickname", "value": "a"}); 500];
    fields.push(json!({"name": "Password", "value": "a"}));
    assert_eq!(
        kind("browser_fill_form", json!({"fields": fields})),
        Some(Password)
    );
}

#[test]
fn a_password_field_is_found_beside_a_stronger_secret() {
    let types = |arguments: Value| {
        types_into_password_field(BrowserIntentV1::Interact, "browser_fill_form", |key| {
            arguments.get(key)
        })
    };
    let field = |name: &str| json!({"name": name, "type": "textbox", "value": "words"});
    assert!(types(
        json!({"fields": [field("Card number"), field("Password")]})
    ));
    assert!(types(
        json!({"fields": [field("Password"), field("One-time code")]})
    ));
    for name in [
        "Card account password",
        "Password one-time code",
        "One-time code or password",
    ] {
        assert!(types(json!({"fields": [field(name)]})), "{name}");
        assert!(types(json!({"element": name, "text": "words"})), "{name}");
    }
    for name in ["One-time password", "One-time passcode", "Card number"] {
        assert!(!types(json!({"fields": [field(name)]})), "{name}");
        assert!(!types(json!({"element": name, "text": "words"})), "{name}");
    }
    assert!(!types(
        json!({"fields": [field("Card number"), field("Email")]})
    ));
}
