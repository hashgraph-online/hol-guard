//! BPN-T074: which calls type a saved secret, and how each stands.

use serde_json::json;
use zeroize::Zeroizing;

use super::*;
use crate::browser_secrets::tests::{FakeKeychain, SITE, VALUE};
use crate::browser_secrets::{add, entry, mark_approved};

const LOGIN: Page<'static> = Page {
    url: "https://shop.example.test/login?next=%2F",
    confirmed: true,
};

fn asked(arguments: Value) -> Option<Named> {
    named(arguments.as_object().unwrap())
}

fn fill_of(name: &str) -> Named {
    asked(json!({"text": format!("{{{{guard:{name}}}}}")})).unwrap()
}

fn secret(home: &std::path::Path, name: &str) -> Entry {
    entry(home, name).unwrap().unwrap()
}

fn saved(names: &[&str]) -> tempfile::TempDir {
    let home = tempfile::tempdir().unwrap();
    let keychain = FakeKeychain::default();
    for name in names {
        add(
            home.path(),
            &keychain,
            name,
            SITE,
            &Zeroizing::new(VALUE.to_owned()),
            false,
        )
        .unwrap();
    }
    home
}

#[test]
fn only_arguments_that_name_a_secret_are_a_fill() {
    for plain in [
        json!({}),
        json!({"text": "hello"}),
        json!({"text": "{{user}}", "element": "Search box"}),
        json!({"fields": [{"name": "Email", "value": "a"}]}),
    ] {
        assert!(asked(plain.clone()).is_none(), "{plain}");
    }
    let form = asked(json!({"fields": [
        {"name": "Password", "value": "{{guard:shop-login}}"},
        {"name": "Repeat", "value": "{{guard:shop-login}}"},
        {"name": "Code", "value": "{{guard:shop-pin}}"},
    ]}))
    .unwrap();
    assert_eq!(form.uses.get("shop-login"), Some(&2));
    assert_eq!(form.uses.get("shop-pin"), Some(&1));
    assert!(!form.broken && !form.more);
}

#[test]
fn other_text_or_a_submit_makes_it_more_than_a_fill() {
    for more in [
        json!({"fields": [{"value": "me"}, {"value": "{{guard:shop-login}}"}]}),
        json!({"fields": [{"value": true}, {"value": "{{guard:shop-login}}"}]}),
        json!({"text": "{{guard:shop-login}}", "submit": true}),
        json!({"text": "{{guard:shop-login}}", "submitKey": "Enter"}),
    ] {
        assert!(asked(more.clone()).unwrap().more, "{more}");
    }
    for only in [
        json!({"text": "{{guard:shop-login}}", "submit": false, "slowly": true}),
        json!({"text": "{{guard:shop-login}}", "submitKey": null, "ref": "e4"}),
        json!({"fields": [{"value": "{{guard:shop-login}}", "type": "textbox"}]}),
    ] {
        assert!(!asked(only.clone()).unwrap().more, "{only}");
    }
}

#[test]
fn a_secret_is_typed_only_from_a_started_browser_on_its_own_confirmed_page() {
    let home = saved(&["shop-login"]);
    let fill = fill_of("shop-login");
    let on = |url| {
        Some(Page {
            url,
            confirmed: true,
        })
    };
    let reported = Some(Page {
        confirmed: false,
        ..LOGIN
    });
    for (named, ready, page, refusal) in [
        (&fill, false, Some(LOGIN), NOT_READY),
        (&fill, true, None, PAGE_UNKNOWN),
        (&fill, true, reported, PAGE_UNKNOWN),
        (&fill, true, on("about:blank"), PAGE_UNKNOWN),
        (&fill, true, on("https://other.example.test/"), OTHER_SITE),
        (&fill, true, on("http://shop.example.test/"), OTHER_SITE),
        (
            &fill,
            true,
            on("https://shop.example.test:8443/"),
            OTHER_SITE,
        ),
        (
            &fill,
            true,
            on("https://shop.example.test.evil.example/"),
            OTHER_SITE,
        ),
        (&fill_of("other-login"), true, Some(LOGIN), UNKNOWN_NAME),
    ] {
        assert_eq!(
            standing(home.path(), named, ready, page),
            Fill::Refused(refusal),
            "{page:?}"
        );
    }
    let around = asked(json!({"text": "pw: {{guard:shop-login}}"})).unwrap();
    assert_eq!(
        standing(home.path(), &around, true, Some(LOGIN)),
        Fill::Refused(NOT_WHOLE)
    );
}

#[test]
fn the_first_use_asks_and_an_approved_one_is_quiet_unless_it_does_more() {
    let home = saved(&["shop-login", "shop-pin"]);
    let fill = fill_of("shop-login");
    let first = standing(home.path(), &fill, true, Some(LOGIN));
    assert!(first.asks_first() && !first.is_quiet() && first.refusal().is_none());
    first.approved(home.path());
    assert!(standing(home.path(), &fill, true, Some(LOGIN)).is_quiet());

    let sends = asked(json!({"text": "{{guard:shop-login}}", "submit": true})).unwrap();
    assert_eq!(
        standing(home.path(), &sends, true, Some(LOGIN)),
        Fill::Bound { quiet: false }
    );
    let both = asked(json!({"fields": [
        {"value": "{{guard:shop-login}}"},
        {"value": "{{guard:shop-pin}}"},
    ]}))
    .unwrap();
    assert_eq!(
        standing(home.path(), &both, true, Some(LOGIN)),
        Fill::First {
            secrets: vec![secret(home.path(), "shop-pin")],
        }
    );
}

#[test]
fn an_approval_for_another_site_leaves_the_secret_waiting() {
    let home = saved(&["shop-login"]);
    let other = Entry {
        site: "https://other.example.test".to_owned(),
        ..secret(home.path(), "shop-login")
    };
    let _ = mark_approved(home.path(), &other);
    assert!(standing(home.path(), &fill_of("shop-login"), true, Some(LOGIN)).asks_first());
}

#[test]
fn only_text_the_tool_types_names_a_secret() {
    // A field's name is not typed, so a placeholder there makes no fill.
    assert!(asked(json!({"element": "{{guard:shop-login}}", "text": "hello"})).is_none());
    // Other typed text makes it more than a fill, wherever the form lists it.
    let mixed = json!({"fields": [
        {"name": "{{guard:shop-login}}", "value": "me"},
        {"name": "Password", "value": "{{guard:shop-login}}"},
    ]});
    assert!(asked(mixed).unwrap().more);
}

#[test]
fn an_unreadable_list_types_nothing() {
    let home = saved(&["shop-login"]);
    std::fs::write(home.path().join("vault/browser-secrets.v1.json"), "{").unwrap();
    assert_eq!(
        standing(home.path(), &fill_of("shop-login"), true, Some(LOGIN)),
        Fill::Refused(UNREADABLE)
    );
}

#[test]
fn only_a_typing_tool_types() {
    let call = |server, tool| BrowserToolCallIdentity {
        harness_tool_name: tool,
        mcp_server_name: Some(server),
        mcp_tool_name: Some(tool),
        package: None,
    };
    for (server, tool, types) in [
        ("playwright", "browser_type", true),
        ("playwright", "browser_fill_form", true),
        ("chrome-devtools", "fill", true),
        ("chrome-devtools", "type_text", true),
        ("playwright", "browser_navigate", false),
        ("notes", "browser_type", false),
    ] {
        assert_eq!(
            types_text(&call(server, tool), &serde_json::Map::new()),
            types,
            "{server} {tool}"
        );
    }
}

/// A list where the person let agents sign in with every secret in `names`.
fn signs_in(names: &[&str]) -> tempfile::TempDir {
    let home = tempfile::tempdir().unwrap();
    let value = Zeroizing::new(VALUE.to_owned());
    for name in names {
        let keychain = FakeKeychain::default();
        add(home.path(), &keychain, name, SITE, &value, true).unwrap();
    }
    home
}

#[test]
fn the_sign_in_choice_makes_the_first_fill_quiet_on_its_own_site_only() {
    let home = signs_in(&["shop-login"]);
    let password = fill_of("shop-login");
    let with_name = asked(json!({"fields": [
        {"name": "Email", "value": "ana@example.test"},
        {"name": "Password", "value": "{{guard:shop-login}}"},
    ]}))
    .unwrap();
    for named in [&password, &with_name] {
        assert!(standing(home.path(), named, true, Some(LOGIN)).is_quiet());
    }
    let elsewhere = Page {
        url: "https://other.example.test/login",
        confirmed: true,
    };
    assert_eq!(
        standing(home.path(), &password, true, Some(elsewhere)),
        Fill::Refused(OTHER_SITE)
    );
    // Without the choice, as for every secret saved before it existed.
    let older = saved(&["shop-login"]);
    assert!(standing(older.path(), &password, true, Some(LOGIN)).asks_first());
}

#[test]
fn the_sign_in_choice_covers_a_user_name_and_nothing_else() {
    let home = signs_in(&["shop-login"]);
    for more in [
        json!({"text": "{{guard:shop-login}}", "submit": true}),
        json!({"fields": [
            {"value": "please send the notes to Ana"},
            {"value": "{{guard:shop-login}}"},
        ]}),
        json!({"fields": [{"value": "ana"}, {"value": "bo"}, {"value": "{{guard:shop-login}}"}]}),
        json!({"fields": [
            {"value": "q7Xv2LmR9tKz4WbN8sYc3HdF6gJp"},
            {"value": "{{guard:shop-login}}"},
        ]}),
    ] {
        let named = asked(more.clone()).unwrap();
        let stands = standing(home.path(), &named, true, Some(LOGIN));
        assert!(!stands.is_quiet(), "{more}");
    }
}

#[test]
fn a_third_try_asks_until_the_time_has_passed() {
    let home = signs_in(&["shop-login"]);
    let fill = fill_of("shop-login");
    let now = crate::approval_browser_surface::now_unix();
    for _ in 0..2 {
        assert!(standing(home.path(), &fill, true, Some(LOGIN)).is_quiet());
        assert!(crate::browser_secrets::note_try(home.path(), "shop-login", now).unwrap());
    }
    assert!(standing(home.path(), &fill, true, Some(LOGIN)).asks_first());
    let kept = secret(home.path(), "shop-login");
    assert!(!kept.may_try(now + 599) && kept.may_try(now + 601));
    // A clock set back gives no new tries.
    assert!(!kept.may_try(now - 10_000));
}

#[test]
fn two_passwords_for_one_site_ask() {
    let home = signs_in(&["shop-login", "shop-admin"]);
    let stands = standing(home.path(), &fill_of("shop-login"), true, Some(LOGIN));
    assert!(stands.asks_first());
}

/// Where the press of a sign-in button stands after Guard typed a password on `page`.
fn press(home: &tempfile::TempDir, page: Page<'_>) -> Option<Fill> {
    let arguments = json!({"ref": "e4", "element": "Sign in"});
    signing_in(
        home.path(),
        "browser_click",
        arguments.as_object().unwrap(),
        Some(page),
    )
}

#[test]
fn the_choice_for_one_password_does_not_send_another_one_of_the_same_site() {
    let home = signs_in(&["shop-login"]);
    assert_eq!(press(&home, LOGIN), Some(Fill::SignIn { confirmed: true }));
    let value = Zeroizing::new(VALUE.to_owned());
    let keychain = FakeKeychain::default();
    add(home.path(), &keychain, "shop-admin", SITE, &value, false).unwrap();
    assert_eq!(press(&home, LOGIN), None);
}

#[test]
fn the_choice_is_quiet_only_where_the_network_cannot_read_the_password() {
    for (site, quiet) in [
        ("http://shop.example.test", false),
        ("https://shop.example.test", true),
        ("http://localhost:4173", true),
    ] {
        let home = tempfile::tempdir().unwrap();
        let value = Zeroizing::new(VALUE.to_owned());
        add(
            home.path(),
            &FakeKeychain::default(),
            "shop-login",
            site,
            &value,
            true,
        )
        .unwrap();
        let url = format!("{site}/login");
        let page = Page {
            url: &url,
            confirmed: true,
        };
        let stands = standing(home.path(), &fill_of("shop-login"), true, Some(page));
        assert_eq!(stands.is_quiet(), quiet, "{site}");
        assert_eq!(stands.asks_first(), !quiet, "{site}");
        assert_eq!(press(&home, page).is_some(), quiet, "{site}");
    }
}

#[test]
fn calls_decided_at_the_same_moment_share_the_tries() {
    let home = signs_in(&["shop-login"]);
    let now = crate::approval_browser_surface::now_unix();
    let given = std::thread::scope(|scope| {
        let calls: Vec<_> = (0..4)
            .map(|_| {
                scope.spawn(|| crate::browser_secrets::note_try(home.path(), "shop-login", now))
            })
            .collect();
        calls
            .into_iter()
            .map(|call| call.join().unwrap())
            .filter(|given| given == &Ok(true))
            .count()
    });
    assert_eq!(given, 2);
}

#[test]
fn a_hidden_field_that_names_another_step_is_told_apart() {
    for text in ["transfer", "delete_account", "confirmDelete", "send money"] {
        assert!(is_other_step(text), "{text}");
    }
    for text in [
        "csrf_token",
        "return_to",
        "login",
        "sign_in",
        "utf8",
        "remember_me",
        "commit",
        "submit",
        "Sign in",
        "Continue",
        "next",
        "on",
    ] {
        assert!(!is_other_step(text), "{text}");
    }
    // A step is found however long the value around it is, and next to the words of a sign-in.
    for filler in [80, 4096] {
        let long = format!("{}-delete-account", "x".repeat(filler));
        assert!(is_other_step(&long), "{filler}");
        assert!(!is_other_step(&"x9".repeat(filler)), "{filler}");
    }
    assert!(is_other_step("sign in and delete account"));
}

#[test]
fn a_click_may_send_the_form_only_when_its_button_fits_a_sign_in() {
    let clicks = |tool: &str, package: &str, arguments: Value, button: Option<&str>| {
        let call = BrowserToolCallIdentity {
            harness_tool_name: tool,
            mcp_server_name: None,
            mcp_tool_name: Some(tool),
            package: Some(package),
        };
        clicks_sign_in(&call, arguments.as_object().unwrap(), button)
    };
    let playwright = |element: &str, button| {
        let arguments = json!({"ref": "e4", "element": element});
        clicks("browser_click", "@playwright/mcp", arguments, button)
    };
    let devtools = |button| {
        clicks(
            "click",
            "chrome-devtools-mcp",
            json!({"uid": "1_4"}),
            button,
        )
    };
    for button in ["Sign in", "Log in", "Continue", " next "] {
        assert!(playwright("the button", Some(button)), "{button}");
        assert!(devtools(Some(button)), "{button}");
    }
    assert!(playwright("Continue", None));
    // The page's own words win over the agent's, and no other high-stakes step passes.
    for button in ["Find", "Continue shopping", "Delete account", "Pay now", ""] {
        assert!(!playwright("Sign in", Some(button)), "{button}");
    }
    assert!(!playwright("Delete account", Some("Continue")));
    assert!(!devtools(None));
}
