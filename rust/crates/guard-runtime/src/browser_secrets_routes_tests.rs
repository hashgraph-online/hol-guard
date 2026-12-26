use serde_json::{json, Value};

use super::{answer, owns, REMOVE, SECRETS};
use crate::browser_secrets::tests::{FakeKeychain, SITE, VALUE};

struct Desk {
    home: tempfile::TempDir,
    keychain: FakeKeychain,
}

impl Desk {
    fn new() -> Self {
        Self {
            home: tempfile::tempdir().unwrap(),
            keychain: FakeKeychain::default(),
        }
    }

    fn ask(&self, method: &str, path: &str, body: &Value) -> (u16, Value) {
        assert!(owns(method, path));
        let body = body.to_string();
        let answer = answer(
            self.home.path(),
            &self.keychain,
            method,
            path,
            body.as_bytes(),
        );
        assert!(!answer.body.to_string().contains(VALUE));
        (answer.status, answer.body)
    }
}

fn shop(sign_in: bool) -> Value {
    json!({"name": "shop", "site": "shop.example.test", "password": VALUE, "sign_in": sign_in})
}

#[test]
fn a_password_is_saved_with_the_choice_listed_without_its_value_and_removed() {
    for sign_in in [true, false] {
        let desk = Desk::new();
        let (status, body) = desk.ask("POST", SECRETS, &shop(sign_in));
        assert_eq!((status, &body["saved"]["sign_in"]), (200, &json!(sign_in)));
        let (status, body) = desk.ask("GET", SECRETS, &json!({}));
        assert_eq!(status, 200);
        assert_eq!(body["secrets"][0]["site"], SITE);
        assert_eq!(body["secrets"][0]["sign_in"], sign_in);
        assert_eq!(body["secrets"][0]["approved"], false);
        let (status, _) = desk.ask("POST", REMOVE, &json!({"name": "shop"}));
        assert_eq!(status, 200);
        assert!(desk.keychain.records.borrow().is_empty());
        let (status, body) = desk.ask("POST", REMOVE, &json!({"name": "shop"}));
        assert_eq!(
            (status, body["error"].as_str()),
            (404, Some("browser_secret_not_found"))
        );
    }
}

#[test]
fn no_request_changes_the_choice_of_a_saved_password() {
    let desk = Desk::new();
    desk.ask("POST", SECRETS, &shop(false));
    let (status, body) = desk.ask("POST", SECRETS, &shop(true));
    assert_eq!(
        (status, body["error"].as_str()),
        (409, Some("browser_secret_exists"))
    );
    let (_, body) = desk.ask("GET", SECRETS, &json!({}));
    assert_eq!(body["secrets"][0]["sign_in"], false);
}

#[test]
fn a_request_that_is_not_whole_saves_nothing() {
    let with = |key: &str, value: Value| {
        let mut body = shop(true);
        body[key] = value;
        body
    };
    let without = |key: &str| {
        let mut body = shop(true);
        body.as_object_mut().unwrap().remove(key);
        body
    };
    for (body, code) in [
        (without("sign_in"), "invalid_request"),
        (without("password"), "invalid_request"),
        (without("site"), "invalid_request"),
        (with("sign_in", json!("yes")), "invalid_request"),
        (with("approved", json!(true)), "invalid_request"),
        (with("name", json!("Shop!")), "browser_secret_name_invalid"),
        (
            with("site", json!("two words")),
            "browser_secret_site_invalid",
        ),
        (
            with("password", json!("short")),
            "browser_secret_value_invalid",
        ),
    ] {
        let desk = Desk::new();
        let (status, answered) = desk.ask("POST", SECRETS, &body);
        assert_eq!((status, answered["error"].as_str()), (400, Some(code)));
        assert!(desk.keychain.records.borrow().is_empty());
    }
}

#[test]
fn a_keychain_that_refuses_is_said_so() {
    let desk = Desk {
        keychain: FakeKeychain {
            broken: true,
            ..FakeKeychain::default()
        },
        ..Desk::new()
    };
    let (status, _) = desk.ask("POST", SECRETS, &shop(true));
    assert_eq!(status, 503);
    let (_, body) = desk.ask("GET", SECRETS, &json!({}));
    assert_eq!(body["secrets"], json!([]));
}
