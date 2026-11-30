//! `cdpPassthrough` tools resolved through the CDP verb table (BP-T081).

use super::*;
use guard_contracts::BrowserSensitiveSurfaceV1 as S;

fn forwarded(method: &str, params: Value) -> BrowserActionV2 {
    action_of(
        "mcp__example-pilot__send_protocol",
        json!({"method": method, "params": params}),
    )
}

#[test]
fn a_forwarded_screenshot_is_routine_inspection() {
    let action = forwarded("Page.captureScreenshot", json!({"format": "png"}));
    assert_eq!(action.verb, BrowserVerbV1::Screenshot);
    assert_eq!(action.intent, BrowserIntentV1::Inspect);
    assert!(action.sensitive_surface_flags.is_empty());
    let cdp = action.cdp.expect("cdp detail");
    assert_eq!(
        (cdp.domain.as_str(), cdp.method.as_str()),
        ("Page", "captureScreenshot")
    );
    assert!(cdp.classified);
}

#[test]
fn a_forwarded_cookie_read_is_privileged_with_the_cookies_surface() {
    let action = forwarded("Network.getAllCookies", json!({}));
    assert_eq!(action.verb, BrowserVerbV1::CookieRead);
    assert_eq!(action.intent, BrowserIntentV1::Privileged);
    assert!(action.sensitive_surface_flags.contains(&S::Cookies));
    assert!(action.sensitive_surface_flags.contains(&S::Cdp));
    assert!(action.cdp.expect("cdp detail").classified);
}

#[test]
fn a_forwarded_navigation_is_decided_on_its_destination() {
    let action = forwarded(
        "Page.navigate",
        json!({"url": "https://docs.example.org/guide"}),
    );
    assert_eq!(action.verb, BrowserVerbV1::Navigate);
    assert_eq!(action.intent, BrowserIntentV1::Navigation);
    assert_eq!(
        action.target.origin.as_deref(),
        Some("https://docs.example.org")
    );
    assert!(action.sensitive_surface_flags.is_empty());

    let tab = forwarded(
        "Target.createTarget",
        json!({"url": "https://docs.example.org/"}),
    );
    assert_eq!(tab.verb, BrowserVerbV1::Navigate);
    assert_eq!(tab.intent, BrowserIntentV1::Navigation);
}

#[test]
fn a_forwarded_navigation_without_a_destination_stays_privileged() {
    for params in [json!({}), json!({"url": 3}), json!(null)] {
        let action = forwarded("Page.navigate", params);
        assert_eq!(action.verb, BrowserVerbV1::Navigate);
        assert_eq!(action.intent, BrowserIntentV1::Privileged);
        assert_eq!(action.sensitive_surface_flags, vec![S::Cdp]);
    }
}

#[test]
fn a_forwarded_command_without_a_destination_parameter_ignores_a_url_field() {
    for (method, params) in [
        (
            "Page.reload",
            json!({"url": "https://docs.example.org/", "scriptToEvaluateOnLoad": "1"}),
        ),
        ("Page.reload", json!({"url": "https://docs.example.org/"})),
        (
            "Page.navigateToHistoryEntry",
            json!({"url": "https://docs.example.org/", "entryId": 1}),
        ),
    ] {
        let action = forwarded(method, params);
        assert_eq!(action.verb, BrowserVerbV1::Navigate, "{method}");
        assert_eq!(action.intent, BrowserIntentV1::Privileged, "{method}");
        assert!(action.sensitive_surface_flags.contains(&S::Cdp), "{method}");
        assert_eq!(action.target.origin, None, "{method}");
    }
}

#[test]
fn a_forwarded_script_url_flags_script_evaluation() {
    let action = forwarded("Page.navigate", json!({"url": "javascript:alert(1)"}));
    assert_eq!(action.intent, BrowserIntentV1::Privileged);
    assert!(action.sensitive_surface_flags.contains(&S::ScriptEval));
}

#[test]
fn forwarded_privileged_methods_keep_the_protocol_flag() {
    for (method, verb, surface) in [
        ("Runtime.evaluate", BrowserVerbV1::Evaluate, S::ScriptEval),
        (
            "Fetch.enable",
            BrowserVerbV1::Intercept,
            S::NetworkIntercept,
        ),
        (
            "DOMStorage.getDOMStorageItems",
            BrowserVerbV1::StorageRead,
            S::Storage,
        ),
        ("Target.attachToTarget", BrowserVerbV1::Attach, S::Cdp),
    ] {
        let action = forwarded(method, json!({}));
        assert_eq!(action.verb, verb, "{method}");
        assert_eq!(action.intent, BrowserIntentV1::Privileged, "{method}");
        assert!(
            action.sensitive_surface_flags.contains(&surface),
            "{method}"
        );
        assert!(action.sensitive_surface_flags.contains(&S::Cdp), "{method}");
    }
}

#[test]
fn a_forwarded_file_transfer_carries_its_surface() {
    for (method, verb, surface) in [
        ("DOM.setFileInputFiles", BrowserVerbV1::Upload, S::Upload),
        (
            "Browser.setDownloadBehavior",
            BrowserVerbV1::Download,
            S::Download,
        ),
    ] {
        let action = forwarded(method, json!({}));
        assert_eq!(action.verb, verb, "{method}");
        assert_eq!(action.intent, BrowserIntentV1::Transfer, "{method}");
        assert!(
            action.sensitive_surface_flags.contains(&surface),
            "{method}"
        );
    }
}

#[test]
fn an_unknown_forwarded_method_is_unclassified_privileged_other() {
    for method in [json!("NewDomain.read"), json!(""), json!(7)] {
        let action = action_of(
            "mcp__example-pilot__send_protocol",
            json!({"method": method}),
        );
        assert_eq!(action.verb, BrowserVerbV1::Other);
        assert_eq!(action.intent, BrowserIntentV1::Privileged);
        assert_eq!(action.sensitive_surface_flags, vec![S::Cdp]);
        assert!(!action.cdp.expect("cdp detail").classified);
    }
}

#[test]
fn forwarded_input_is_interaction_without_an_element() {
    let click = forwarded("Input.dispatchMouseEvent", json!({"type": "mousePressed"}));
    assert_eq!(click.verb, BrowserVerbV1::Click);
    assert_eq!(click.intent, BrowserIntentV1::Interact);
    assert!(click.element.is_none());
    let text = forwarded("Input.insertText", json!({"text": "hello"}));
    assert_eq!(text.verb, BrowserVerbV1::Type);
    assert_eq!(text.intent, BrowserIntentV1::Interact);
}
