use serde_json::{json, Value};

use super::*;

const SHOP: &str = "https://shop.example.test/a";
const APP: &str = "http://localhost:3000/";
const CHROME: &str = "claude-in-chrome";
const PANE: &str = "Claude_Browser";

fn call(server: &str, tool: &str, arguments: Value) -> ProductCall {
    let payload = json!({
        "tool_name": format!("mcp__{server}__{tool}"),
        "tool_input": arguments,
        "permission_mode": "default",
    });
    ProductCall::read("claude-code", &payload).unwrap()
}

fn listed(ran_on: &str, tabs: &[(&str, &str)]) -> Value {
    let mut block = format!("Tab Context:\n- Executed on tabId: {ran_on}\n- Available tabs:");
    for (tab, address) in tabs {
        block.push_str(&format!("\n  • tabId {tab}: \"Title\" (\"{address}\")"));
    }
    json!([{"type": "text", "text": "done"}, {"type": "text", "text": block}])
}

fn opened(address: &str) -> OpenedTabs {
    let mut tabs = OpenedTabs::default();
    let open = call(CHROME, "navigate", json!({"url": address, "tabId": 7}));
    tabs.starts(&open);
    assert_eq!(tabs.answered(&open, &listed("7", &[("7", address)])), None);
    tabs
}

fn quiet(tabs: &OpenedTabs, tool: &str, arguments: Value) -> bool {
    tabs.covers(&call(CHROME, tool, arguments), true)
}

fn click() -> Value {
    json!({"action": "left_click", "coordinate": [3, 4]})
}

#[test]
fn every_look_at_an_opened_page_is_quiet() {
    let tabs = opened(SHOP);
    for (tool, arguments) in [
        ("computer", json!({"action": "screenshot", "scale": 0.5})),
        ("computer", json!({"action": "wait", "duration": 2})),
        (
            "computer",
            json!({"action": "zoom", "region": [0, 0, 9, 9]}),
        ),
        ("find", json!({"query": "price"})),
        ("get_page_text", json!({"tabId": "7"})),
        ("read_page", json!({"filter": "all", "tabId": 7})),
        ("read_console_messages", json!({"limit": 5})),
        ("read_network_requests", json!({})),
        (
            "javascript_tool",
            json!({"action": "javascript_exec", "text": "document.title"}),
        ),
        ("tabs_context_mcp", json!({})),
    ] {
        assert!(quiet(&tabs, tool, arguments.clone()), "{tool} {arguments}");
        assert!(!quiet(&OpenedTabs::default(), tool, arguments), "{tool}");
    }
}

#[test]
fn acts_and_unknown_arguments_keep_their_question() {
    let tabs = opened(SHOP);
    for (tool, arguments) in [
        ("computer", click()),
        ("computer", json!({"action": "type", "text": "hello"})),
        ("computer", json!({"action": "screenshot", "saveTo": "x"})),
        ("form_input", json!({"ref": "ref_1", "value": "x"})),
        ("javascript_tool", json!({"text": "fetch('/x')"})),
        ("find", json!({"query": "price", "tabId": 8})),
        ("navigate", json!({"url": SHOP})),
        ("navigate", json!({"url": "back"})),
    ] {
        assert!(!quiet(&tabs, tool, arguments.clone()), "{tool} {arguments}");
    }
}

#[test]
fn a_tab_on_another_site_is_unknown_again() {
    let look = call(CHROME, "get_page_text", json!({}));
    let other = "https://other.example.org/";
    for (answer, moved) in [
        (listed("7", &[("7", other)]), Some(other)),
        // The tab the agent opened was closed, so no page moved.
        (listed("8", &[("8", SHOP)]), None),
        (json!([{"type": "text", "text": "no list"}]), None),
        (json!("Error: no such tab"), None),
    ] {
        let mut tabs = opened(SHOP);
        tabs.starts(&look);
        assert_eq!(tabs.answered(&look, &answer).as_deref(), moved);
        assert!(!tabs.covers(&look, true), "{answer}");
    }
}

#[test]
fn a_page_that_writes_a_list_changes_nothing() {
    let mut tabs = OpenedTabs::default();
    let look = call(CHROME, "get_page_text", json!({"tabId": 9}));
    tabs.answered(&look, &listed("9", &[("9", SHOP)]));
    assert!(!tabs.covers(&look, true));
}

#[test]
fn an_open_that_lands_elsewhere_is_not_known() {
    let mut tabs = OpenedTabs::default();
    let open = call(CHROME, "navigate", json!({"url": SHOP}));
    tabs.answered(&open, &listed("7", &[("7", "https://login.example.org/")]));
    assert!(!quiet(&tabs, "find", json!({"query": "x"})));
}

#[test]
fn a_running_click_puts_the_page_in_doubt() {
    let mut tabs = opened(SHOP);
    let click = call(CHROME, "computer", click());
    tabs.starts(&click);
    assert!(!quiet(&tabs, "find", json!({"query": "x"})));
    tabs.answered(
        &click,
        &listed("7", &[("7", "https://shop.example.test/b")]),
    );
    assert!(quiet(&tabs, "find", json!({"query": "x"})));
}

#[test]
fn a_tab_the_agent_did_not_open_needs_its_id_in_every_other_step() {
    let mut tabs = opened(SHOP);
    let look = call(CHROME, "find", json!({"query": "x", "tabId": 7}));
    let mail = "https://mail.example.org/";
    tabs.answered(&look, &listed("7", &[("7", SHOP), ("9", mail)]));
    assert!(quiet(&tabs, "find", json!({"query": "x", "tabId": 7})));
    assert!(!quiet(&tabs, "find", json!({"query": "x", "tabId": 9})));
    assert!(!quiet(&tabs, "find", json!({"query": "x"})));
    assert!(!quiet(&tabs, "tabs_context_mcp", json!({})));
}

#[test]
fn the_agents_own_local_app_is_free() {
    let mut tabs = opened(APP);
    assert!(quiet(&tabs, "computer", click()));
    assert!(quiet(
        &tabs,
        "javascript_tool",
        json!({"text": "fetch('/api')"})
    ));
    assert!(quiet(
        &tabs,
        "form_input",
        json!({"ref": "r", "value": "x"})
    ));
    // The click may have left the app, so the next act waits for the answer. A look does not.
    let click = call(CHROME, "computer", click());
    tabs.starts(&click);
    assert!(!tabs.covers(&click, true));
    assert!(quiet(&tabs, "find", json!({"query": "x"})));
    tabs.answered(&click, &listed("7", &[("7", SHOP)]));
    assert!(!quiet(&tabs, "find", json!({"query": "x"})));
}

#[test]
fn the_panes_answer_without_an_address() {
    let answer = json!([{"type": "text", "text":
        "{\"serverId\":\"s\",\"tabId\":\"t1\",\"reused\":false,\"navOk\":true}\n\nOpened."}]);
    let look = call(PANE, "computer", json!({"action": "screenshot"}));
    let click = call(PANE, "computer", click());
    for (address, known) in [(APP, true), (SHOP, false)] {
        let mut tabs = OpenedTabs::default();
        let open = call(PANE, "preview_start", json!({"url": address}));
        tabs.starts(&open);
        tabs.answered(&open, &answer);
        assert_eq!(tabs.covers(&look, true), known);
        assert!(!tabs.covers(&click, true));
        tabs.answered(&look, &listed("t1", &[("t1", address)]));
        assert_eq!(tabs.covers(&click, true), known);
    }
}

#[test]
fn a_batch_is_as_quiet_as_its_loudest_step() {
    let part = |name: &str, input: Value| json!({"name": name, "input": input});
    let shot = || part("computer", json!({"action": "screenshot"}));
    let batch = |actions: Vec<Value>| call(CHROME, "browser_batch", json!({"actions": actions}));
    let find = || part("find", json!({"query": "x"}));
    let act = || part("computer", click());
    let shop = opened(SHOP);
    assert!(shop.covers(&batch(vec![shot(), find(), shot()]), true));
    assert!(!shop.covers(&batch(vec![shot(), act(), find()]), true));
    let elsewhere = part("navigate", json!({"url": "https://other.example.org/"}));
    assert!(!shop.covers(&batch(vec![elsewhere, shot()]), true));
    let app = opened(APP);
    assert!(app.covers(&batch(vec![act(), shot()]), true));
    assert!(!app.covers(&batch(vec![act(), act()]), true));
    let open = batch(vec![part("navigate", json!({"url": APP})), shot()]);
    assert!(OpenedTabs::default().covers(&open, true));
    assert!(!OpenedTabs::default().covers(&open, false));
}

#[test]
fn guards_own_page_and_other_local_services_are_never_known() {
    for address in [
        "http://127.0.0.1:5474/",
        "http://localhost:9222/json",
        "http://localhost:631/",
        "file:///tmp/a.html",
    ] {
        let mut tabs = OpenedTabs::default();
        let open = json!({"tool_name": "mcp__claude-in-chrome__navigate",
            "tool_input": {"url": address, "tabId": 7}});
        let open = ProductCall::read("claude-code", &open).unwrap();
        tabs.answered(&open, &listed("7", &[("7", address)]));
        assert!(!quiet(&tabs, "find", json!({"query": "x"})), "{address}");
    }
}

/// The page and element a step works on.
fn target(tabs: &OpenedTabs, tool: &str, arguments: Value) -> Option<(String, Option<String>)> {
    tabs.target(&call(CHROME, tool, arguments))
        .map(|target| (target.page, target.element))
}

fn press(element: &str) -> Value {
    json!({"action": "left_click", "ref": element, "tabId": 7})
}

fn elements_listed(tabs: &mut OpenedTabs, tab: &str, pages: &[(&str, &str)]) {
    let find = call(CHROME, "find", json!({"query": "save", "tabId": 7}));
    let mut answer = listed(tab, pages);
    answer[0]["text"] = json!("- button \"Save draft\" [ref_1]\n- button [ref_2]");
    tabs.starts(&find);
    tabs.answered(&find, &answer);
}

#[test]
fn a_named_click_has_the_page_and_the_name() {
    let mut tabs = opened(SHOP);
    assert_eq!(target(&tabs, "computer", press("ref_1")), None);
    elements_listed(&mut tabs, "7", &[("7", SHOP)]);
    let named = Some((SHOP.to_owned(), Some("Save draft".to_owned())));
    assert_eq!(target(&tabs, "computer", press("ref_1")), named);
    assert_eq!(target(&tabs, "computer", press("ref_2")), None);
    assert_eq!(target(&tabs, "computer", click()), None);
    // While the click runs the page may move. Its answer says that the page stayed.
    let clicked = call(CHROME, "computer", press("ref_1"));
    tabs.starts(&clicked);
    assert_eq!(target(&tabs, "computer", press("ref_1")), None);
    tabs.answered(&clicked, &listed("7", &[("7", SHOP)]));
    let typed = json!({"action": "type", "text": "blue", "tabId": 7});
    assert_eq!(target(&tabs, "computer", typed), named);
    // Another page has other elements.
    tabs.starts(&clicked);
    tabs.answered(
        &clicked,
        &listed("7", &[("7", "https://shop.example.test/b")]),
    );
    assert_eq!(target(&tabs, "computer", press("ref_1")), None);
}

#[test]
fn a_page_loaded_again_loses_its_names() {
    let mut tabs = opened(SHOP);
    elements_listed(&mut tabs, "7", &[("7", SHOP)]);
    let open = call(CHROME, "navigate", json!({"url": SHOP, "tabId": 7}));
    tabs.starts(&open);
    tabs.answered(&open, &listed("7", &[("7", SHOP)]));
    assert_eq!(target(&tabs, "computer", press("ref_1")), None);
}

#[test]
fn a_tab_the_person_opened_is_named_but_never_quiet() {
    let mut tabs = OpenedTabs::default();
    elements_listed(&mut tabs, "7", &[("7", SHOP)]);
    let look = json!({"action": "screenshot", "tabId": 7});
    assert!(!quiet(&tabs, "computer", look.clone()));
    assert_eq!(
        target(&tabs, "computer", look.clone()),
        Some((SHOP.to_owned(), None))
    );
    assert!(target(&tabs, "computer", press("ref_1")).is_some());
    tabs.starts(&call(CHROME, "computer", press("ref_1")));
    assert_eq!(target(&tabs, "computer", look), None);
}

#[test]
fn a_step_without_a_tab_has_no_page_among_several() {
    let mut tabs = opened(SHOP);
    let look = || json!({"action": "screenshot"});
    assert!(target(&tabs, "computer", look()).is_some());
    let other = ("9", "https://mail.example.test/");
    elements_listed(&mut tabs, "7", &[("7", SHOP), other]);
    assert_eq!(target(&tabs, "computer", look()), None);
}

#[test]
fn a_mode_that_skips_the_products_question_keeps_guards_own() {
    let look = call(CHROME, "get_page_text", json!({"tabId": 7}));
    assert!(opened(SHOP).covers(&look, true));
    assert!(!opened(SHOP).covers(&look, false));
    assert!(opened(APP).covers(&look, false));
}

/// The agent's own app in tab 7, the person's shop in tab 9.
fn with_the_persons_tab() -> OpenedTabs {
    let mut tabs = OpenedTabs::default();
    let open = call(CHROME, "navigate", json!({"url": APP, "tabId": 7}));
    tabs.starts(&open);
    tabs.answered(&open, &listed("7", &[("7", APP), ("9", SHOP)]));
    tabs
}

#[test]
fn a_step_that_ran_without_a_report_ends_a_local_pages_quiet_look() {
    let mut tabs = opened(APP);
    let look = call(CHROME, "get_page_text", json!({"tabId": 7}));
    assert!(tabs.covers(&look, false));
    // The click could have led to another site, and in this mode the product asks nothing.
    tabs.starts(&call(CHROME, "computer", click()));
    assert!(!tabs.covers(&look, false));
    tabs.answered(&look, &listed("7", &[("7", APP)]));
    assert!(tabs.covers(&look, false));
}

#[test]
fn a_closed_tab_leaves_no_tab_in_front() {
    let mut tabs = with_the_persons_tab();
    let close = call(CHROME, "tabs_close_mcp", json!({"tabId": 7}));
    assert!(tabs.covers(&close, true));
    assert!(!quiet(&tabs, "tabs_close_mcp", json!({"tabId": 9})));
    tabs.starts(&close);
    tabs.answered(&close, &json!([{"type": "text", "text": "Closed tab 7"}]));
    for arguments in [json!({}), json!({"tabId": 7}), json!({"tabId": 9})] {
        assert!(!quiet(&tabs, "get_page_text", arguments));
    }
    assert!(!quiet(&tabs, "tabs_close_mcp", json!({})));
}

#[test]
fn a_new_or_chosen_tab_is_the_one_in_front() {
    let mut tabs = with_the_persons_tab();
    let choose = call(CHROME, "tabs_select", json!({"tabId": 9}));
    tabs.starts(&choose);
    tabs.answered(&choose, &json!("Selected"));
    assert!(!quiet(&tabs, "get_page_text", json!({})));
    assert!(quiet(&tabs, "get_page_text", json!({"tabId": 7})));

    let mut tabs = opened(APP);
    let new = call(CHROME, "tabs_create_mcp", json!({}));
    tabs.starts(&new);
    tabs.answered(&new, &json!("Created a tab"));
    assert!(!quiet(&tabs, "get_page_text", json!({})));
}

#[test]
fn the_list_of_tabs_moves_the_known_pages() {
    let list = |tabs: Value| json!([{"type": "text", "text": tabs.to_string()}]);
    let context = call(CHROME, "tabs_context_mcp", json!({}));
    // The person took the agent's tab to another page.
    let mut tabs = opened(APP);
    let moved = list(json!({"availableTabs": [{"tabId": 7, "title": "Shop", "url": SHOP}]}));
    tabs.starts(&context);
    tabs.answered(&context, &moved);
    let look = call(CHROME, "get_page_text", json!({"tabId": 7}));
    assert!(!tabs.pages(&look).contains(&APP.to_owned()));
    assert!(!tabs.covers(&look, false));
    // A list Guard cannot read leaves no page certain.
    let mut tabs = opened(APP);
    tabs.starts(&context);
    tabs.answered(&context, &json!("something else"));
    assert!(!tabs.covers(&look, false));
}

#[test]
fn a_batch_names_the_pages_it_opens_itself() {
    let tabs = opened(APP);
    let batch = call(
        CHROME,
        "browser_batch",
        json!({"actions": [
            {"name": "get_page_text", "input": {"tabId": 7}},
            {"name": "navigate", "input": {"url": SHOP, "tabId": 7}},
            {"name": "get_page_text", "input": {"tabId": 7}},
        ]}),
    );
    assert_eq!(tabs.pages(&batch), [APP.to_owned(), SHOP.to_owned()]);
}

#[test]
fn a_look_that_empties_a_log_is_no_look() {
    for tabs in [opened(SHOP), opened(APP)] {
        for tool in ["read_console_messages", "read_network_requests"] {
            assert!(quiet(&tabs, tool, json!({"clear": false})));
            assert!(!quiet(&tabs, tool, json!({"clear": true})));
        }
    }
}

#[test]
fn a_batch_never_makes_the_persons_tab_the_agents() {
    let both = [("7", SHOP), ("8", SHOP)];
    let batch = |open: Value| {
        let actions = json!({"actions": [
            {"name": "navigate", "input": open},
            {"name": "computer", "input": {"action": "screenshot", "tabId": 8}},
        ]});
        call(CHROME, "browser_batch", actions)
    };
    let find = |tab: u64| json!({"query": "x", "tabId": tab});
    // The open ran in the tab in front, and only the look names the person's own tab.
    let mut tabs = OpenedTabs::default();
    tabs.answered(&batch(json!({"url": SHOP})), &listed("8", &both));
    assert!(!quiet(&tabs, "find", find(8)));
    assert!(!quiet(&tabs, "find", find(7)));
    let mut tabs = OpenedTabs::default();
    tabs.answered(
        &batch(json!({"url": SHOP, "tabId": 7})),
        &listed("8", &both),
    );
    assert!(!quiet(&tabs, "find", find(8)));
    assert!(quiet(&tabs, "find", find(7)));
}

#[test]
fn a_batch_moves_the_focus_only_on_the_tab_it_used() {
    let both = [("7", SHOP), ("8", SHOP)];
    let ready = || {
        let mut tabs = opened(SHOP);
        for (tab, name) in [("7", "Search"), ("8", "Password")] {
            let tab_id: u64 = tab.parse().unwrap();
            let find = call(CHROME, "find", json!({"query": "field", "tabId": tab_id}));
            let mut answer = listed(tab, &both);
            answer[0]["text"] = json!(format!("- textbox \"{name}\" [ref_1]"));
            tabs.answered(&find, &answer);
            let click = json!({"action": "left_click", "ref": "ref_1", "tabId": tab_id});
            tabs.answered(&call(CHROME, "computer", click), &listed(tab, &both));
        }
        tabs
    };
    let typed = json!({"action": "type", "text": "blue", "tabId": 8});
    let name = |tabs: &OpenedTabs| target(tabs, "computer", typed.clone()).and_then(|at| at.1);
    let after = |click: Value| {
        let mut tabs = ready();
        let batch = json!({"actions": [
            {"name": "computer", "input": click},
            {"name": "computer", "input": {"action": "screenshot", "tabId": 8}},
        ]});
        tabs.answered(&call(CHROME, "browser_batch", batch), &listed("8", &both));
        name(&tabs)
    };
    assert_eq!(name(&ready()).as_deref(), Some("Password"));
    let click = json!({"action": "left_click", "ref": "ref_1", "tabId": 7});
    assert_eq!(after(click).as_deref(), Some("Password"));
    // Nobody can say which tab this one used.
    let click = json!({"action": "left_click", "ref": "ref_1"});
    assert_eq!(after(click), None);
    // Typing and scrolling leave the focus where it was on every tab.
    for step in [
        json!({"action": "type", "text": "blue"}),
        json!({"action": "scroll", "ref": "ref_1", "scroll_direction": "down"}),
    ] {
        assert_eq!(after(step.clone()).as_deref(), Some("Password"), "{step}");
    }
}

#[test]
fn a_batch_without_a_list_leaves_no_page_certain() {
    let batch = json!({"actions": [
        {"name": "get_page_text", "input": {}},
        {"name": "javascript_tool", "input": {"text": "document.title"}},
    ]});
    let batch = call(PANE, "browser_batch", batch);
    let look = call(PANE, "get_page_text", json!({}));
    let mut tabs = opened(SHOP);
    assert!(tabs.covers(&batch, true));
    tabs.starts(&batch);
    // What a script returns is the page's text, whatever it looks like.
    let said = listed("7", &[("7", SHOP)]);
    tabs.answered(&batch, &json!([{"type": "text", "text": said[1]["text"]}]));
    assert!(!tabs.covers(&look, true));
    tabs.answered(&look, &listed("7", &[("7", SHOP)]));
    assert!(tabs.covers(&look, true));
}
