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
fn an_ordinary_control_the_page_named_needs_no_question() {
    let relay = shown();
    for reference in ["e1", "e2", "e9"] {
        assert!(click(&relay, reference), "{reference}");
    }
    let search = json!({"ref": "e3", "text": "red kettle", "submit": true});
    assert!(marked(&relay, "browser_type", search, SHOP));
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
