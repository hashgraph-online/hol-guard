use super::*;
use serde_json::json;

const SHOP: &str = "https://shop.example.test/items";
const SNAPSHOT: &str = "- link \"Price list\" [ref=e1] [cursor=pointer]:\n- button \"Find\" [ref=e2]\n- searchbox \"Search\" [ref=e3]\n- button \"Delete account\" [ref=e4]\n- button \"Submit comment\" [ref=e5]\n- textbox \"Password\" [ref=e6]\n- button \"Show more\" [ref=e7]\n- text: button \"Show more\" [ref=e7]\n- textbox \"City\" [ref=e8]\n- button \"Next page\" [ref=e9]\n- button [ref=e10]";

fn call(tool: &str, arguments: Value) -> Value {
    json!({"params": {"name": tool, "arguments": arguments}})
}

fn shown() -> FirstClick {
    let mut relay = FirstClick::of_launch(true);
    relay.answered("browser_navigate", Some(SHOP), "", false);
    relay.answered("browser_snapshot", Some(SHOP), SNAPSHOT, false);
    relay
}

fn marked(relay: &FirstClick, tool: &str, arguments: Value, page: &str) -> bool {
    let mut request = json!({});
    let message = call(tool, arguments);
    relay.note(
        Some("@playwright/mcp"),
        message["params"].as_object().unwrap(),
        Some(page),
        &mut request,
    );
    request.get(FIELD) == Some(&Value::Bool(true))
}

fn click(relay: &FirstClick, reference: &str) -> bool {
    let arguments = json!({"element": "a control", "ref": reference});
    marked(relay, "browser_click", arguments, SHOP)
}

#[test]
fn a_browser_guard_did_not_start_has_no_ordinary_step() {
    let mut request = json!({});
    let message = call("browser_click", json!({"ref": "e1"}));
    let params = message["params"].as_object().unwrap();
    shown().note(None, params, Some(SHOP), &mut request);
    assert_eq!(request, json!({}));
}

#[test]
fn a_button_has_the_words_the_open_page_gave_it() {
    let relay = shown();
    let message = call("click", json!({"uid": "e2", "element": "Sign in"}));
    let params = message["params"].as_object().unwrap();
    assert_eq!(relay.button(params, Some(SHOP)), Some("Find"));
    assert_eq!(
        relay.button(params, Some("https://other.example.org/")),
        None
    );
    // With no page known the words only have the browser asked for it.
    assert_eq!(relay.button(params, None), Some("Find"));
    let unseen = call("click", json!({"uid": "e99"}));
    let params = unseen["params"].as_object().unwrap();
    assert_eq!(relay.button(params, Some(SHOP)), None);
}

#[test]
fn an_ordinary_control_the_page_named_needs_no_question() {
    let relay = shown();
    for reference in ["e1", "e2", "e9"] {
        assert!(click(&relay, reference), "{reference}");
    }
    let search = json!({"ref": "e3", "text": "red kettle", "submit": true});
    assert!(marked(&relay, "browser_type", search, SHOP));
}

#[test]
fn a_driver_that_numbers_its_tabs_takes_the_same_ordinary_steps() {
    let mut relay = FirstClick::of_launch(true);
    relay.answered("take_snapshot", Some(SHOP), SNAPSHOT, false);
    let numbered = |uid: &str| json!({"uid": uid, "pageId": 1});
    assert!(marked(&relay, "click", numbered("e1"), SHOP));
    assert!(!marked(&relay, "click", numbered("e4"), SHOP));
    let elsewhere = "https://other.example.org/";
    assert!(!marked(&relay, "click", numbered("e1"), elsewhere));
}

#[test]
fn a_snapshot_that_names_its_page_only_in_its_first_line_shows_controls() {
    let first_step = |opening: &str| {
        let mut relay = FirstClick::of_launch(true);
        relay.answered("navigate_page", Some(SHOP), "", false);
        let text = format!(
            "## Latest page snapshot\n{opening}\n  uid=1_1 link \"Blue mug\" url=\"{SHOP}/1\"\n"
        );
        relay.answered("take_snapshot", None, &text, false);
        let step = call("click", json!({"uid": "1_1", "pageId": 1}));
        let params = step["params"].as_object().unwrap().clone();
        let asks_the_browser = relay.is_ordinary(&params, relay.shown_on.as_deref());
        let on = |page| relay.is_ordinary(&params, Some(page)).is_some();
        (
            asks_the_browser.is_some(),
            on(SHOP),
            on("https://other.example.test/"),
        )
    };
    let named = format!("uid=1_0 RootWebArea \"Shop\" url=\"{SHOP}\"");
    assert_eq!(first_step(&named), (true, true, false));
    for doubtful in [
        format!("uid=1_0 RootWebArea \"x\" url=\"{SHOP}\" url=\"https://other.example.test/\""),
        format!("uid=1_0 RootWebArea \"x\" url=\"{SHOP}\" focused"),
        format!("uid=1_0 heading \"x\" url=\"{SHOP}\""),
        format!("RootWebArea \"Shop\" url=\"{SHOP}\""),
        "uid=1_0 RootWebArea \"Shop\"".to_owned(),
    ] {
        assert_eq!(first_step(&doubtful), (false, false, false), "{doubtful}");
    }
}

#[test]
fn a_strict_an_unnamed_or_a_doubtful_control_asks() {
    let relay = shown();
    // A strict step, a button that sends, a reference the page wrote twice, a nameless one and
    // one the page never showed.
    for reference in ["e4", "e5", "e7", "e10", "e99"] {
        assert!(!click(&relay, reference), "{reference}");
    }
    let other = json!({"element": "Delete account", "ref": "e1"});
    assert!(!marked(&relay, "browser_click", other, SHOP));
    let extra = json!({"ref": "e1", "modifiers": ["Meta"]});
    assert!(!marked(&relay, "browser_click", extra, SHOP));
    let elsewhere = "https://other.example.org/";
    assert!(!marked(
        &relay,
        "browser_click",
        json!({"ref": "e1"}),
        elsewhere
    ));
}

#[test]
fn typed_text_must_be_plain_and_go_into_an_ordinary_field() {
    let relay = shown();
    let typed = |reference: &str, text: &str, submit: bool| {
        let arguments = json!({"ref": reference, "text": text, "submit": submit});
        marked(&relay, "browser_type", arguments, SHOP)
    };
    assert!(typed("e8", "Lisbon", false));
    assert!(!typed("e8", "Lisbon", true));
    assert!(!typed("e6", "Lisbon", false));
    assert!(!typed("e3", "Zk3vQ9xT7mB2nR8wL5cY1dH4", false));
    // A name with a tag may come from a file or a command, however ordinary it reads.
    assert!(typed("e8", "utf8 lamps under 16gb", false));
    assert!(!typed("e8", "open dana-4f1b, please", false));
}

#[test]
fn a_page_that_moved_on_shows_no_control_guard_knows() {
    let mut relay = shown();
    let message = call("browser_click", json!({"ref": "e1"}));
    relay.forwarding("playwright", &message, Some(SHOP));
    assert!(!click(&relay, "e1"));
    assert!(relay.throwaway());
}

#[test]
fn after_typing_only_a_button_that_looks_something_up_is_ordinary() {
    let mut relay = shown();
    let message = call("browser_type", json!({"ref": "e8", "text": "Lisbon"}));
    relay.forwarding("playwright", &message, Some(SHOP));
    assert!(click(&relay, "e2"));
    assert!(!click(&relay, "e9"));
}

#[test]
fn a_typing_answer_that_names_no_page_keeps_the_controls_for_that_page_only() {
    let mut relay = shown();
    let message = call("browser_type", json!({"ref": "e8", "text": "Lisbon"}));
    relay.forwarding("playwright", &message, Some(SHOP));
    relay.answered("browser_type", None, "typed", false);
    let find = json!({"ref": "e2"});
    let elsewhere = "https://shop.example.test/account";
    assert!(marked(&relay, "browser_click", find.clone(), SHOP));
    assert!(!marked(&relay, "browser_click", find.clone(), elsewhere));
    // With no page known the mark is only the reason to ask the browser for it.
    let mut request = json!({});
    let click = call("browser_click", find.clone());
    let params = click["params"].as_object().unwrap();
    relay.note(Some("@playwright/mcp"), params, None, &mut request);
    assert_eq!(request.get(FIELD), Some(&Value::Bool(true)));
    // Any other answer without a page still forgets them.
    relay.answered("browser_tabs", None, "", false);
    assert!(!marked(&relay, "browser_click", find, SHOP));
}

#[test]
fn a_password_the_agent_typed_and_a_shared_browser_end_it() {
    let mut relay = shown();
    let message = call("browser_type", json!({"ref": "e6", "text": "hunter"}));
    relay.forwarding("playwright", &message, Some(SHOP));
    assert!(!relay.throwaway());
    assert!(!click(&relay, "e1"));

    let mut shared = FirstClick::of_launch(false);
    shared.answered("browser_navigate", Some(SHOP), "", false);
    shared.answered("browser_snapshot", Some(SHOP), SNAPSHOT, false);
    assert!(!click(&shared, "e1"));
}

#[test]
fn a_saved_password_keeps_only_its_own_site() {
    let mut relay = shown();
    let fill = call(
        "browser_type",
        json!({"ref": "e6", "text": "{{guard:shop-login}}"}),
    );
    relay.forwarding("playwright", &fill, Some(SHOP));
    assert_eq!(relay.signed_in(), site_of(SHOP).as_deref());
    let other = "https://other.example.org/";
    relay.answered("browser_navigate", Some(other), "", false);
    relay.answered("browser_snapshot", Some(other), SNAPSHOT, false);
    assert!(!marked(
        &relay,
        "browser_click",
        json!({"ref": "e1"}),
        other
    ));
    relay.forwarding("playwright", &fill, Some(other));
    assert!(!relay.throwaway());
}

#[test]
fn after_the_persons_turn_only_the_site_they_came_back_on_stays_ordinary() {
    let mut relay = shown();
    assert!(!relay.handed_over(0));
    assert!(relay.handed_over(1));
    // One turn counts once, and the controls Guard knew are gone with the page.
    assert!(!relay.handed_over(1));
    assert!(!relay.throwaway());
    assert!(!click(&relay, "e1"));
    relay.answered("browser_snapshot", Some(SHOP), SNAPSHOT, false);
    assert_eq!(relay.signed_in(), site_of(SHOP).as_deref());
    assert!(click(&relay, "e1"));
}

#[test]
fn a_page_guard_cannot_name_after_a_turn_leaves_the_decision_to_the_next() {
    let mut relay = shown();
    assert!(relay.knows(0));
    relay.handed_over(1);
    assert!(relay.knows(1) && !relay.knows(2));
    relay.answered("browser_snapshot", None, SNAPSHOT, false);
    assert!(!relay.throwaway());
    assert!(!click(&relay, "e1"));
    relay.answered("browser_snapshot", Some(SHOP), SNAPSHOT, false);
    assert_eq!(relay.signed_in(), site_of(SHOP).as_deref());
    assert!(click(&relay, "e1"));
}

#[test]
fn a_step_before_the_page_is_read_or_another_site_ends_it() {
    let mut relay = shown();
    relay.handed_over(1);
    let open = call("browser_navigate", json!({"url": SHOP}));
    relay.forwarding("playwright", &open, Some(SHOP));
    relay.answered("browser_snapshot", Some(SHOP), SNAPSHOT, false);
    assert!(!relay.throwaway());

    // The person signed in on one site and came back on another: two sign-ins in one browser.
    let mut relay = shown();
    relay.handed_over(1);
    relay.answered("browser_snapshot", Some(SHOP), SNAPSHOT, false);
    relay.handed_over(2);
    let other = "https://other.example.org/";
    relay.answered("browser_snapshot", Some(other), SNAPSHOT, false);
    assert!(!relay.throwaway());
}

#[test]
fn where_the_person_is_signed_in_a_button_asks_whatever_it_is_called() {
    let mut relay = shown();
    let fill = call(
        "browser_type",
        json!({"ref": "e6", "text": "{{guard:shop-login}}"}),
    );
    relay.forwarding("playwright", &fill, Some(SHOP));
    let next = "https://shop.example.test/home";
    relay.answered("browser_navigate", Some(next), "", false);
    relay.answered("browser_snapshot", Some(next), SNAPSHOT, false);
    assert!(relay.signed_in().is_some());
    let at = |tool: &str, arguments: Value| marked(&relay, tool, arguments, next);
    assert!(at("browser_click", json!({"ref": "e1"})));
    for button in ["e2", "e9"] {
        assert!(!at("browser_click", json!({"ref": button})), "{button}");
    }
    assert!(at("browser_type", json!({"ref": "e3", "text": "lamp"})));
    assert!(!at(
        "browser_type",
        json!({"ref": "e3", "text": "lamp", "submit": true})
    ));
}

#[test]
fn what_was_typed_counts_on_its_own_host_only() {
    let next_page_is_quiet = |address: &str, step: Value| {
        let mut relay = shown();
        let city = call("browser_type", json!({"ref": "e8", "text": "Lisbon"}));
        relay.forwarding("playwright", &city, Some(SHOP));
        relay.forwarding("playwright", &step, Some(SHOP));
        relay.answered("browser_snapshot", Some(address), SNAPSHOT, false);
        marked(&relay, "browser_click", json!({"ref": "e9"}), address)
    };
    let press = || call("browser_click", json!({"ref": "e2"}));
    assert!(!next_page_is_quiet(SHOP, press()));
    assert!(!next_page_is_quiet(
        "https://shop.example.test/items?city=1#top",
        press()
    ));
    // A page can give itself another path and keep its fields. Another host it cannot.
    assert!(!next_page_is_quiet(
        "https://shop.example.test/found",
        press()
    ));
    assert!(next_page_is_quiet(
        "https://help.shop.example.test/found",
        press()
    ));
}

#[test]
fn opening_an_address_does_not_forget_what_was_typed() {
    // The address may only start a download, and the page with the typed text stays open.
    for (tool, arguments) in [
        ("browser_navigate", json!({"url": SHOP})),
        (
            "browser_navigate",
            json!({"url": "https://shop.example.test/list.pdf"}),
        ),
        ("browser_navigate_back", json!({})),
    ] {
        let mut relay = shown();
        let city = call("browser_type", json!({"ref": "e8", "text": "Lisbon"}));
        relay.forwarding("playwright", &city, Some(SHOP));
        relay.forwarding("playwright", &call(tool, arguments), Some(SHOP));
        relay.answered("browser_snapshot", Some(SHOP), SNAPSHOT, false);
        let press = marked(&relay, "browser_click", json!({"ref": "e9"}), SHOP);
        assert!(!press, "{tool}");
    }
}
