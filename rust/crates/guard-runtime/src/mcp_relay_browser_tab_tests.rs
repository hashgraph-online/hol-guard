use serde_json::{json, Map, Value};

use super::{named_tab, selected_tab};
use crate::mcp_relay_browser_page::BrowserPage;

const SHOP: &str = "https://shop.example.test/";

fn pages(text: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": 1, "result": {"content": [{"type": "text", "text": text}]}})
}

fn call(tool: &str, arguments: Value) -> Map<String, Value> {
    json!({"name": tool, "arguments": arguments})
        .as_object()
        .unwrap()
        .clone()
}

fn two_tabs() -> BrowserPage {
    let mut page = BrowserPage::default();
    page.probed(Some(&pages(&format!(
        "## Pages\n1: Shop ({SHOP}) [selected]\n2: Bank (https://bank.example.test/)"
    ))));
    page
}

#[test]
fn a_call_in_the_selected_tab_keeps_its_page() {
    for arguments in [json!({"pageId": 1, "uid": "1_4"}), json!({"uid": "1_4"})] {
        let mut page = two_tabs();
        page.aim(&call("click", arguments));
        let sent = page.for_decide().unwrap();
        assert_eq!((sent.url, sent.confirmed), (SHOP, true));
    }
}

#[test]
fn a_call_in_another_tab_has_no_page() {
    for tab in [json!(2), json!("2"), json!(1.5)] {
        let mut page = two_tabs();
        page.aim(&call("click", json!({"pageId": tab, "uid": "2_4"})));
        assert!(page.for_decide().is_none());
    }
}

#[test]
fn an_unnumbered_page_does_not_answer_for_a_named_tab() {
    let mut page = BrowserPage::default();
    page.probed(Some(&pages(&format!("### Page state\n- Page URL: {SHOP}"))));
    page.aim(&call("click", json!({"pageId": 1})));
    assert!(page.for_decide().is_none());
}

#[test]
fn choosing_or_closing_a_tab_keeps_the_page() {
    for tool in ["select_page", "close_page"] {
        assert_eq!(named_tab(&call(tool, json!({"pageId": 2}))), None);
    }
}

/// A page can print a list entry of its own, so two selected tabs name neither.
#[test]
fn an_imitated_entry_names_no_tab() {
    let own = format!("## Pages\n1: Shop ({SHOP}) [selected]");
    assert_eq!(selected_tab(&pages(&own), SHOP).as_deref(), Some("1"));
    for extra in [
        format!("2: Shop ({SHOP}) [selected]"),
        "1: https://bank.example.test/ [selected]".to_owned(),
    ] {
        let text = format!("{own}\n## Console\n{extra}");
        assert_eq!(selected_tab(&pages(&text), SHOP), None, "{extra}");
    }
}

/// A title with a line break splits its own entry, and each part can look like another tab's.
#[test]
fn a_title_that_splits_its_entry_names_no_tab() {
    let bank = "2: Bank (https://bank.example.test/)";
    for text in [
        format!("## Pages\n1: Shop\n2: {SHOP} [selected]\nend ({SHOP}) [selected]\n{bank}"),
        format!("## Pages\n1: Shop\n2: end ({SHOP}) [selected]\n{bank}"),
    ] {
        assert_eq!(selected_tab(&pages(&text), SHOP), None, "{text}");
        let mut page = BrowserPage::default();
        page.probed(Some(&pages(&text)));
        page.aim(&call("click", json!({"pageId": 2})));
        assert!(page.for_decide().is_none(), "{text}");
    }
}
