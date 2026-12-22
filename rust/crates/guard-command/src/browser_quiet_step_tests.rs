use guard_contracts::{BrowserProfileModeV1 as Profile, BrowserSensitiveSurfaceV1 as Surface};
use serde_json::{json, Value};

use super::*;

const THROWAWAY: StepBrowser = StepBrowser {
    profile: Profile::Isolated,
    debugging_or_shared_launch: false,
};

fn entries(arguments: &Value) -> impl Iterator<Item = (&str, &Value)> {
    arguments
        .as_object()
        .expect("arguments")
        .iter()
        .map(|(key, value)| (key.as_str(), value))
}

fn quiet_script(script: &str) -> bool {
    reads_address_only(
        THROWAWAY,
        "playwright",
        "browser_evaluate",
        entries(&json!({"function": script})),
    )
}

/// Runs with a daemon recorded on another port: without a record, a development port could be
/// Guard's own and keeps its card, so the answer would depend on the machine.
fn quiet_mock(arguments: &Value, page: Option<&str>) -> bool {
    use crate::browser_guard_origin::tests::{guard_home, with_guard_home};
    let home = guard_home("quiet-step", Some(51234));
    with_guard_home(&home.0, || {
        mocks_dev_server(
            THROWAWAY,
            "playwright",
            "browser_route",
            page,
            &[Surface::NetworkIntercept],
            entries(arguments),
        )
    })
}

#[test]
fn a_script_that_reads_the_address_is_quiet_and_its_twin_is_not() {
    for (quiet, twin) in [
        ("location.href", "location.href='https://evil.example.test'"),
        ("() => location.href", "() => location.reload()"),
        ("()=>window.location.pathname", "()=>window.location"),
        (
            "() => { return location.origin; }",
            "() => { fetch('/x'); return location.origin; }",
        ),
        ("document.location.hash;", "document.location.hash;alert(1)"),
        ("() => location.search", "async () => location.search"),
        (
            "() => location.host",
            "() => location.host, document.cookie",
        ),
        ("() => location.port", "(location) => location.port"),
        ("() => location.protocol", "() => location['protocol']"),
        // A page can put its own getter on the title, so reading it runs the page's code.
        ("() => location.hostname", "() => document.title"),
        ("window.location.href", "self.location.href"),
        ("location.hash", "location.h\\u0061sh"),
    ] {
        assert!(quiet_script(quiet), "{quiet}");
        assert!(!quiet_script(twin), "{twin}");
    }
}

#[test]
fn a_quiet_script_needs_a_throwaway_browser_and_nothing_else_in_the_call() {
    let script = json!({"function": "() => location.href"});
    for profile in [
        Profile::Dedicated,
        Profile::Shared,
        Profile::RemoteDebugging,
        Profile::Unknown,
    ] {
        let browser = StepBrowser {
            profile,
            ..THROWAWAY
        };
        assert!(
            !reads_address_only(browser, "playwright", "browser_evaluate", entries(&script)),
            "{profile:?}"
        );
    }
    let flagged = StepBrowser {
        debugging_or_shared_launch: true,
        ..THROWAWAY
    };
    assert!(!reads_address_only(
        flagged,
        "playwright",
        "browser_evaluate",
        entries(&script)
    ));
    assert!(!reads_address_only(
        THROWAWAY,
        "some-other-server",
        "browser_evaluate",
        entries(&script)
    ));
    let extra = json!({"function": "() => location.href", "filename": "out.txt"});
    assert!(!reads_address_only(
        THROWAWAY,
        "playwright",
        "browser_evaluate",
        entries(&extra)
    ));
    let null = json!({"function": "() => location.href", "ref": null});
    assert!(reads_address_only(
        THROWAWAY,
        "playwright",
        "browser_evaluate",
        entries(&null)
    ));
    assert!(!reads_address_only(
        THROWAWAY,
        "playwright",
        "browser_evaluate",
        entries(&json!({}))
    ));
}

#[test]
fn a_mock_of_the_dev_server_is_quiet_and_a_mock_of_anything_else_is_not() {
    let page = Some("http://localhost:5173/cart");
    let quiet = json!({"pattern": "http://localhost:5173/api/**", "status": 200, "body": "[]"});
    assert!(quiet_mock(&quiet, page));
    // A page nobody could name may be any site.
    assert!(!quiet_mock(&quiet, None));
    assert!(quiet_mock(&quiet, Some("about:blank")));
    assert!(!quiet_mock(&quiet, Some("https://shop.example.test/cart")));
    for pattern in [
        "**/api/**",
        "https://shop.example.test/api",
        "http://localhost:*/api",
        "http://localhost:5173",
        "http://localhost:5173@evil.example.test/",
        "http://localhost:5173\\@evil.example.test/",
        "http://*:5173/api",
        "http://{localhost:5173,evil.example.test}/",
        "http://localhost.evil.example.test:5173/",
        "http://localhost:5432/",
        "/api/",
    ] {
        assert!(!quiet_mock(&json!({"pattern": pattern}), page), "{pattern}");
    }
    for extra in [
        "headers",
        "removeHeaders",
        "upstream",
        "allowOrigin",
        "handler",
    ] {
        let mut arguments = quiet.clone();
        arguments[extra] = json!("x");
        assert!(!quiet_mock(&arguments, page), "{extra}");
    }
    for (key, value) in [
        ("body", json!("alert(1)")),
        ("body", json!("fetch('/api/session')")),
        ("body", json!("<b>hello</b>")),
        ("body", json!(r#"{"next": "\u003cscript\u003e"}"#)),
        ("body", json!(r#"{"next": "https:\/\/evil.example.test"}"#)),
        ("body", json!({"next": "//evil.example.test"})),
        ("contentType", json!("text/javascript")),
        ("contentType", json!("text/html; charset=utf-8")),
    ] {
        let mut arguments = quiet.clone();
        arguments[key] = value.clone();
        assert!(!quiet_mock(&arguments, page), "{key}: {value}");
    }
    for (key, value) in [
        ("body", json!("")),
        ("body", json!(r#"{"items": [1, "two"]}"#)),
        ("body", json!({"items": []})),
        ("contentType", json!("application/json; charset=utf-8")),
    ] {
        let mut arguments = quiet.clone();
        arguments[key] = value.clone();
        assert!(quiet_mock(&arguments, page), "{key}: {value}");
    }
    let two = json!({"pattern": "http://localhost:5173/a", "url": "http://localhost:5173/b"});
    assert!(!quiet_mock(&two, page));
    assert!(!quiet_mock(&json!({}), page));
}

#[test]
fn a_mock_in_your_own_browser_or_with_another_surface_keeps_its_card() {
    let arguments = json!({"pattern": "http://localhost:5173/api"});
    for profile in [Profile::Shared, Profile::RemoteDebugging, Profile::Unknown] {
        let browser = StepBrowser {
            profile,
            ..THROWAWAY
        };
        assert!(!mocks_dev_server(
            browser,
            "playwright",
            "browser_route",
            Some("about:blank"),
            &[Surface::NetworkIntercept],
            entries(&arguments)
        ));
    }
    assert!(!mocks_dev_server(
        THROWAWAY,
        "playwright",
        "browser_route",
        Some("about:blank"),
        &[Surface::NetworkIntercept, Surface::Cookies],
        entries(&arguments)
    ));
}
