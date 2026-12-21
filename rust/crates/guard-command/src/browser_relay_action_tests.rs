//! Relayed protocol commands as browser actions (BP-T083).

use super::*;
use guard_contracts::{BrowserSensitiveSurfaceV1 as S, BrowserVerbV1};

const GUARD: &str = "http://localhost:5474";

fn decide(
    method: &str,
    destination: Option<&str>,
    site: Option<&str>,
) -> (BrowserActionV2, RelayVerdict) {
    let command = RelayCommand {
        method,
        url_bearing: matches!(method, "Page.navigate" | "Target.createTarget"),
        destination,
        site,
        sends_form: false,
    };
    let context = RelayContext {
        session_ref_digest: Some("relay-session"),
        guard_origins: &[GUARD],
    };
    let action = relay_action(&command, &context);
    let verdict = relay_verdict(&action);
    (action, verdict)
}

fn review(reason: &str, site_grantable: bool) -> RelayVerdict {
    RelayVerdict::Review {
        reason: reason.to_owned(),
        site_grantable,
    }
}

#[test]
fn routine_navigation_is_decided_on_its_destination_and_may_take_a_site_grant() {
    let (action, verdict) = decide(
        "Page.navigate",
        Some("https://docs.example.org/guide?q=1"),
        Some("https://other.example.com"),
    );
    assert_eq!(action.verb, BrowserVerbV1::Navigate);
    assert_eq!(action.intent, BrowserIntentV1::Navigation);
    assert!(action.sensitive_surface_flags.is_empty());
    assert_eq!(action.driver.id, RELAY_DRIVER_ID);
    assert_eq!(action.session.harness, RELAY_HARNESS);
    assert_eq!(
        action.session.profile_mode,
        BrowserProfileModeV1::RemoteDebugging
    );
    assert_eq!(
        action.target.origin.as_deref(),
        Some("https://docs.example.org")
    );
    assert_eq!(verdict, review("Page.navigate needs review", true));
    let (tab, verdict) = decide(
        "Target.createTarget",
        Some("https://docs.example.org/"),
        None,
    );
    assert_eq!(tab.intent, BrowserIntentV1::Navigation);
    assert_eq!(verdict, review("Target.createTarget needs review", true));
}

#[test]
fn a_screenshot_is_decided_on_the_tracked_site() {
    let (action, verdict) = decide(
        "Page.captureScreenshot",
        None,
        Some("https://shop.example.com"),
    );
    assert_eq!(action.intent, BrowserIntentV1::Inspect);
    assert_eq!(
        action.target.origin.as_deref(),
        Some("https://shop.example.com")
    );
    assert_eq!(verdict, review("Page.captureScreenshot needs review", true));
}

#[test]
fn a_cookie_read_is_privileged_and_never_site_grantable() {
    let (action, verdict) = decide(
        "Network.getAllCookies",
        None,
        Some("https://bank.example.com"),
    );
    assert_eq!(action.intent, BrowserIntentV1::Privileged);
    assert!(action.sensitive_surface_flags.contains(&S::Cookies));
    assert_eq!(verdict, review("Network.getAllCookies needs review", false));
}

#[test]
fn interaction_and_script_keep_their_review() {
    for method in ["Input.dispatchMouseEvent", "Runtime.evaluate"] {
        let (_, verdict) = decide(method, None, Some("https://shop.example.com"));
        assert_eq!(verdict, review(&format!("{method} needs review"), false));
    }
}

#[test]
fn a_javascript_destination_runs_script_and_has_no_site() {
    let (action, verdict) = decide("Page.navigate", Some("javascript:alert(1)"), None);
    assert!(action.sensitive_surface_flags.contains(&S::ScriptEval));
    assert_eq!(action.target.origin, None);
    assert_eq!(verdict, review("Page.navigate has no known site", false));
}

#[test]
fn a_command_with_no_known_site_is_never_site_grantable() {
    let (_, verdict) = decide("Page.captureScreenshot", None, None);
    assert_eq!(
        verdict,
        review("Page.captureScreenshot has no known site", false)
    );
    // A URL-bearing command whose destination the relay did not bound has none, whatever the
    // frame's current origin is.
    let (action, verdict) = decide("Page.navigate", None, Some("https://shop.example.com"));
    assert_eq!(action.target.origin, None);
    assert_eq!(verdict, review("Page.navigate has no known site", false));
}

#[test]
fn a_command_on_a_guard_origin_is_blocked() {
    let (_, verdict) = decide(
        "Page.navigate",
        Some("http://localhost:5474/requests"),
        None,
    );
    assert_eq!(
        verdict,
        RelayVerdict::Block {
            reason: "Page.navigate on a Guard page is blocked".to_owned(),
        }
    );
    let (_, verdict) = decide(
        "Page.captureScreenshot",
        None,
        Some("http://localhost:5474"),
    );
    assert!(matches!(verdict, RelayVerdict::Block { .. }));
}

#[test]
fn an_unknown_method_is_privileged() {
    let (action, verdict) = decide("Madeup.doThing", None, Some("https://shop.example.com"));
    assert_eq!(action.verb, BrowserVerbV1::Other);
    assert_eq!(action.intent, BrowserIntentV1::Privileged);
    assert_eq!(verdict, review("Madeup.doThing needs review", false));
}
