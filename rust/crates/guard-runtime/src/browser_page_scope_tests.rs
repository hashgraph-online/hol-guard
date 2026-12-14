use serde_json::{json, Map, Value};

use super::page_origin;

const PAGE: Option<&str> = Some("https://shop.example.test/cart");

fn map(value: Value) -> Map<String, Value> {
    value.as_object().cloned().expect("object")
}

fn interact() -> Map<String, Value> {
    map(json!({"intent": "browser.interact", "operation": "browser_click"}))
}

#[test]
fn a_call_without_a_url_acts_on_the_page_origin() {
    let arguments = map(json!({"ref": "e12", "element": "Add to cart"}));
    assert_eq!(
        page_origin(&interact(), &arguments, PAGE).as_deref(),
        Some("https://shop.example.test")
    );
}

#[test]
fn a_call_with_its_own_url_is_decided_on_that_destination() {
    let navigate = map(json!({
        "intent": "browser.navigation",
        "target_url": "https://partner.example.invalid/",
        "target_origin": "https://partner.example.invalid",
    }));
    assert_eq!(page_origin(&navigate, &Map::new(), PAGE), None);
    // A URL the intent could not place on an origin is not given the page's.
    let relative = map(json!({"intent": "browser.interact", "target_url": "/checkout"}));
    assert_eq!(page_origin(&relative, &Map::new(), PAGE), None);
}

#[test]
fn a_navigation_without_a_url_has_no_known_destination() {
    let back = map(json!({"intent": "browser.navigation", "operation": "browser_navigate_back"}));
    assert_eq!(page_origin(&back, &Map::new(), PAGE), None);
}

#[test]
fn a_call_aimed_at_a_frame_has_no_known_origin() {
    for arguments in [
        json!({"ref": "f2e7", "element": "Pay"}),
        json!({"frameSelector": "iframe#checkout", "selector": "button"}),
        json!({"fields": [{"ref": "e3"}, {"ref": "f1e4"}]}),
        // A drag from the page into a frame, and from a frame onto the page.
        json!({"startRef": "e3", "endRef": "f1e4", "startElement": "Card"}),
        json!({"startRef": "f2e1", "endRef": "e9"}),
    ] {
        assert_eq!(
            page_origin(&interact(), &map(arguments.clone()), PAGE),
            None,
            "{arguments}"
        );
    }
}

#[test]
fn an_unknown_or_blank_page_gives_no_origin() {
    let arguments = map(json!({"ref": "e12"}));
    assert_eq!(page_origin(&interact(), &arguments, None), None);
    assert_eq!(
        page_origin(&interact(), &arguments, Some("about:blank")),
        None
    );
}

#[test]
fn a_page_that_is_not_a_web_page_names_no_site() {
    let arguments = map(json!({"ref": "e12"}));
    for url in [
        "file://fileserver.example.test/share/report.html",
        "chrome-extension://abcdefghijklmnop/popup.html",
        "chrome://settings/passwords",
        "ftp://files.example.test/pub/",
    ] {
        assert_eq!(
            page_origin(&interact(), &arguments, Some(url)),
            None,
            "{url}"
        );
    }
    assert!(page_origin(&interact(), &arguments, Some("HTTPS://Shop.example.test/")).is_some());
}
