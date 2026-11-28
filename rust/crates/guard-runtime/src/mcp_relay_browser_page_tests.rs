use serde_json::{json, Value};

use super::{reported_page_url, BrowserPage};

fn text_response(text: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": 1, "result": {"content": [{"type": "text", "text": text}]}})
}

fn answered(page: &mut BrowserPage, text: &str) {
    page.forwarding();
    page.answered(&text_response(text));
}

#[test]
fn a_playwright_style_page_report_sets_the_page() {
    let mut page = BrowserPage::default();
    answered(
        &mut page,
        "### Ran Playwright code\nawait page.goto('https://shop.example.test/');\n\n### Page state\n- Page URL: https://shop.example.test/cart\n- Page Title: Cart",
    );
    assert_eq!(page.current(), Some("https://shop.example.test/cart"));
}

#[test]
fn a_devtools_style_selected_page_sets_the_page() {
    let mut page = BrowserPage::default();
    answered(
        &mut page,
        "## Pages\n0: https://docs.example.test/ \n1: https://shop.example.test/cart [selected]",
    );
    assert_eq!(page.current(), Some("https://shop.example.test/cart"));
}

#[test]
fn a_redirect_is_followed_to_the_page_the_driver_reports() {
    let mut page = BrowserPage::default();
    answered(&mut page, "- Page URL: https://shop.example.test/");
    // The navigation asked for the shop; the driver landed somewhere else.
    answered(&mut page, "- Page URL: https://login.example.invalid/sso");
    assert_eq!(page.current(), Some("https://login.example.invalid/sso"));
}

#[test]
fn a_new_tab_the_driver_switches_to_becomes_the_page() {
    let mut page = BrowserPage::default();
    answered(&mut page, "- Page URL: https://shop.example.test/");
    answered(
        &mut page,
        "### Open tabs\n- 0: [Shop] (https://shop.example.test/)\n- 1: (current) [Partner] (https://partner.example.invalid/)\n\n### Page state\n- Page URL: https://partner.example.invalid/",
    );
    assert_eq!(page.current(), Some("https://partner.example.invalid/"));
}

#[test]
fn a_call_decided_while_another_is_in_flight_has_no_page() {
    let mut page = BrowserPage::default();
    answered(&mut page, "- Page URL: https://shop.example.test/");
    page.forwarding();
    assert_eq!(page.current(), None, "the call in flight may be navigating");
    page.answered(&text_response("- Page URL: https://shop.example.test/next"));
    assert_eq!(page.current(), Some("https://shop.example.test/next"));
}

#[test]
fn a_call_that_was_never_written_leaves_the_page_alone() {
    let mut page = BrowserPage::default();
    answered(&mut page, "- Page URL: https://shop.example.test/");
    page.forwarding();
    page.not_written();
    assert_eq!(page.current(), Some("https://shop.example.test/"));
}

#[test]
fn an_answer_without_a_page_report_makes_the_page_unknown() {
    let mut page = BrowserPage::default();
    answered(&mut page, "- Page URL: https://shop.example.test/");
    answered(&mut page, "Clicked the button.");
    assert_eq!(page.current(), None);
}

#[test]
fn an_error_or_conflicting_report_makes_the_page_unknown() {
    let error = json!({"result": {"isError": true, "content": [
        {"type": "text", "text": "- Page URL: https://shop.example.test/"}
    ]}});
    assert_eq!(reported_page_url(&error), None);
    assert_eq!(reported_page_url(&json!({"error": {"code": -1}})), None);
    // Page text imitating the report next to the driver's own line.
    let spoofed = text_response(
        "- Page URL: https://attacker.example.invalid/\n- generic: Page URL: x\n- Page URL: https://shop.example.test/",
    );
    assert_eq!(reported_page_url(&spoofed), None);
}

#[test]
fn a_blank_or_malformed_page_is_not_known() {
    for text in [
        "- Page URL: about:blank",
        "- Page URL: ",
        "- Page URL: https://shop.example.test/a b",
        "0: about:blank [selected]",
        "page: 0: https://shop.example.test/ [selected]",
    ] {
        assert_eq!(reported_page_url(&text_response(text)), None, "{text}");
    }
}

#[test]
fn structured_content_reports_the_page_too() {
    let response = json!({"result": {
        "content": [],
        "structuredContent": {"pageUrl": "https://shop.example.test/cart"}
    }});
    assert_eq!(
        reported_page_url(&response).as_deref(),
        Some("https://shop.example.test/cart")
    );
}
