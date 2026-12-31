//! BPN-T074: how the decide reads the page a saved secret is about to be typed on.

use super::*;
use crate::browser_secrets::tests::{FakeKeychain, SITE, VALUE};

fn typing(home: &std::path::Path, page: Option<Value>) -> McpRelayDecideRequestV1 {
    let mut asked = request("playwright", "browser_type", page);
    asked.guard_home = home.to_string_lossy().into_owned();
    let arguments = json!({"ref": "e3", "text": "{{guard:shop-login}}"});
    asked.arguments = serde_json::from_value(json!({
        "format": "mapping",
        "entries": [["ref", "e3"], ["text", "{{guard:shop-login}}"]],
    }))
    .unwrap();
    asked.params = json!({"name": "browser_type", "arguments": arguments});
    asked.browser_fill_ready = true;
    asked
}

fn saved() -> tempfile::TempDir {
    saved_with(false)
}

fn saved_with(sign_in: bool) -> tempfile::TempDir {
    let home = tempfile::tempdir().unwrap();
    let value = zeroize::Zeroizing::new(VALUE.to_owned());
    crate::browser_secrets::add(
        home.path(),
        &FakeKeychain::default(),
        "shop-login",
        SITE,
        &value,
        sign_in,
    )
    .unwrap();
    home
}

fn click(home: &std::path::Path, element: &str, page: Option<Value>) -> McpRelayDecideRequestV1 {
    let mut asked = request("playwright", "browser_click", page);
    asked.guard_home = home.to_string_lossy().into_owned();
    asked.arguments = serde_json::from_value(json!({
        "format": "mapping",
        "entries": [["ref", "e5"], ["element", element]],
    }))
    .unwrap();
    asked.params = json!({"name": "browser_click", "arguments": {"ref": "e5", "element": element}});
    asked.browser_sign_in_ready = true;
    asked
}

#[test]
fn the_sign_in_click_after_guards_own_fill_needs_no_card() {
    let home = saved_with(true);
    let here = || on("https://shop.example.test/login", true);
    let filled = |asked: &McpRelayDecideRequestV1| fill(asked).is_some_and(|fill| fill.is_quiet());
    assert!(filled(&click(home.path(), "Sign in button", here())));
    // Guard typed nothing here, so the click asks as it always did.
    let mut unfilled = click(home.path(), "Sign in button", here());
    unfilled.browser_sign_in_ready = false;
    assert_eq!(fill(&unfilled), None);
    // The relay read the button's own words, so a form that goes on with "Continue" counts.
    assert!(filled(&click(home.path(), "Continue", here())));
    // Another step, another site and a password that only the person signs in with ask too.
    for name in ["Delete account button", "Pay now button"] {
        assert_eq!(fill(&click(home.path(), name, here())), None, "{name}");
    }
    let other = on("https://other.example.test/login", true);
    assert_eq!(fill(&click(home.path(), "Sign in button", other)), None);
    let asks_first = saved();
    let old = click(asks_first.path(), "Sign in button", here());
    assert_eq!(fill(&old), None);
}

#[test]
fn a_sign_in_click_on_an_unconfirmed_page_is_probed_and_never_refused() {
    let home = saved_with(true);
    let stale = on("https://shop.example.test/login", false);
    let asked = click(home.path(), "Sign in button", stale);
    let standing = fill(&asked).expect("a sign-in");
    assert!(!standing.is_quiet() && standing.refusal().is_none());
    assert!(probe_fill(&asked, Some(&standing)).is_some());
    // With nothing to probe, the click only keeps its card.
    let unknown = click(home.path(), "Sign in button", None);
    let standing = fill(&unknown).expect("a sign-in");
    assert!(!standing.is_quiet() && standing.refusal().is_none());
    assert!(probe_fill(&unknown, Some(&standing)).is_none());
}

fn on(url: &str, confirmed: bool) -> Option<Value> {
    Some(json!({"url": url, "confirmed": confirmed}))
}

#[test]
fn an_unconfirmed_page_is_probed_before_anything_is_typed() {
    let home = saved();
    let asked = typing(home.path(), on("https://shop.example.test/login", false));
    let standing = fill(&asked).expect("a fill");
    assert!(standing.needs_page());
    let Some(Answer::ConfirmPage { tool, .. }) = probe_fill(&asked, Some(&standing)) else {
        panic!("the page is probed");
    };
    assert_eq!(tool, "browser_tabs");
    // With no page and no offer to probe there is nothing to ask, so the call is refused.
    let unknown = typing(home.path(), None);
    let standing = fill(&unknown).expect("a fill");
    assert!(probe_fill(&unknown, Some(&standing)).is_none());
    assert!(standing.refusal().is_some());
}

#[test]
fn a_confirmed_page_settles_the_fill_without_a_probe() {
    let home = saved();
    let here = typing(home.path(), on("https://shop.example.test/login", true));
    let standing = fill(&here).expect("a fill");
    assert!(standing.asks_first());
    assert!(probe_fill(&here, Some(&standing)).is_none());
    let other = typing(home.path(), on("https://other.example.test/login", true));
    let standing = fill(&other).expect("a fill");
    assert!(standing.refusal().is_some() && !standing.needs_page());
    assert!(probe_fill(&other, Some(&standing)).is_none());
}

#[test]
fn a_browser_guard_did_not_start_is_refused_and_a_click_is_no_fill() {
    let home = saved();
    let mut foreign = typing(home.path(), on("https://shop.example.test/login", true));
    foreign.browser_fill_ready = false;
    assert!(fill(&foreign).expect("a fill").refusal().is_some());
    foreign.build.tool_name = "browser_click".to_owned();
    assert!(fill(&foreign).is_none());
    let plain = request("playwright", "browser_type", None);
    assert!(fill(&plain).is_none());
}

#[test]
fn only_a_password_guard_types_itself_counts_as_made_safe() {
    let home = saved_with(true);
    let here = || on("https://shop.example.test/login", true);
    let typed = |asked: &McpRelayDecideRequestV1| fill(asked).is_some_and(|fill| fill.types());
    assert!(typed(&typing(home.path(), here())));
    assert!(!typed(&click(home.path(), "Sign in button", here())));
}
