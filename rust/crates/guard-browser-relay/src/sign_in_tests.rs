//! The press after a fill, with a synthetic page.

use std::cell::RefCell;

use serde_json::{json, Value};
use zeroize::Zeroizing;

use crate::command::{parse_command, Command};
use crate::fills::{FillOrder, Fills, Step};
use crate::sign_in::SignInWords;

const NAME: &str = "{{guard:demo}}";
const SITE: &str = "https://app.example.com";
const WORDS: SignInWords = SignInWords {
    button: |text| text == "Sign in",
    user_name: |text| !text.is_empty() && !text.contains(' '),
    other_step: |text| text == "delete",
};

fn command(method: &str, session: &str, params: Value) -> Command {
    let command = json!({"id": 9, "method": method, "sessionId": session, "params": params});
    parse_command(&command.to_string()).unwrap()
}

fn mouse(kind: &str, session: &str) -> Command {
    let params = json!({"type": kind, "x": 12, "y": 34.5, "button": "left", "clickCount": 1});
    command("Input.dispatchMouseEvent", session, params)
}

/// A relay that typed the password in the page `S` and closed that call.
fn filled() -> Fills {
    let fills = Fills::default();
    fills.open(
        "type",
        vec![FillOrder {
            placeholder: NAME.to_owned(),
            site: SITE.to_owned(),
            value: Zeroizing::new("Synthetic pass+word/42".to_owned()),
            uses: 1,
        }],
    );
    let typing = command("Input.insertText", "S", json!({"text": NAME}));
    fills.step(&typing, Some(SITE), &|_, _| Some("typed".to_owned()));
    fills.close("type");
    fills
}

fn form(name: &str, texts: &[&str]) -> Option<String> {
    Some(
        json!({"name": name, "texts": texts, "hidden": ["csrf", "a1"], "to": "/session"})
            .to_string(),
    )
}

fn press(fills: &Fills, command: &Command, answer: Option<String>) -> Step {
    fills.step(command, Some(SITE), &|_, _| answer.clone())
}

fn held(step: &Step) -> bool {
    matches!(step, Step::Answer(reply) if reply.contains("was not pressed"))
}

#[test]
fn the_button_of_the_filled_form_is_pressed_once() {
    let fills = filled();
    assert!(fills.typed_on(Some(SITE)));
    fills.arm("click", WORDS);
    let asked = RefCell::new(Vec::new());
    let step = fills.step(
        &mouse("mousePressed", "S"),
        Some(SITE),
        &|session, script| {
            asked
                .borrow_mut()
                .push((session.map(str::to_owned), script.to_owned()));
            form("Sign in", &["demo-user"])
        },
    );
    assert_eq!(step, Step::Pass);
    let asked = asked.into_inner();
    assert_eq!(asked.len(), 1);
    assert_eq!(asked[0].0.as_deref(), Some("S"));
    assert!(asked[0].1.ends_with(",12.0,34.5)") || asked[0].1.ends_with(",12,34.5)"));
    // The release and the pointer's way there need no check.
    for kind in ["mouseMoved", "mouseReleased"] {
        assert_eq!(press(&fills, &mouse(kind, "S"), None), Step::Pass);
    }
    // One fill serves one press.
    assert!(!fills.typed_on(Some(SITE)));
    let again = press(&fills, &mouse("mousePressed", "S"), form("Sign in", &[]));
    assert!(held(&again));
}

#[test]
fn anything_but_that_button_is_not_pressed() {
    let answers = [
        // The form goes to another site, holds another value, or is no form at all.
        Some("no".to_owned()),
        form("Delete account", &["demo-user"]),
        form("", &[]),
        form("Sign in", &["demo-user", "more"]),
        form("Sign in", &["the text of a note"]),
        Some("{}".to_owned()),
        None,
    ];
    for answer in answers {
        let fills = filled();
        fills.arm("click", WORDS);
        let step = press(&fills, &mouse("mousePressed", "S"), answer.clone());
        assert!(held(&step), "{answer:?}");
        assert!(!fills.typed_on(Some(SITE)), "{answer:?}");
    }
}

#[test]
fn a_press_guard_cannot_check_is_not_sent() {
    let fills = filled();
    fills.arm("click", WORDS);
    let other_page = mouse("mousePressed", "T");
    assert!(held(&press(&fills, &other_page, form("Sign in", &[]))));
    let right = json!({"type": "mousePressed", "x": 1, "y": 1, "button": "right"});
    let right = command("Input.dispatchMouseEvent", "S", right);
    assert!(held(&press(&fills, &right, form("Sign in", &[]))));
    let tap = command(
        "Input.dispatchTouchEvent",
        "S",
        json!({"type": "touchStart"}),
    );
    assert!(held(&press(&fills, &tap, form("Sign in", &[]))));
}

#[test]
fn a_press_the_person_allowed_is_left_alone() {
    let fills = filled();
    let pressed = mouse("mousePressed", "S");
    assert_eq!(press(&fills, &pressed, None), Step::Pass);
    fills.arm("click", WORDS);
    fills.close("click");
    assert_eq!(press(&fills, &pressed, None), Step::Pass);
    assert!(!Fills::default().typed_on(Some(SITE)));
}

#[test]
fn a_form_that_hides_another_step_is_not_sent() {
    let shown = |hidden: Value, to: Value| {
        json!({"name": "Sign in", "texts": ["demo-user"], "hidden": hidden, "to": to}).to_string()
    };
    for (answer, sent) in [
        (shown(json!(["csrf", "a1"]), json!("/session")), true),
        (shown(json!([]), json!("/session")), true),
        (shown(json!(["action", "delete"]), json!("/session")), false),
        (shown(json!(["delete", ""]), json!("/session")), false),
        (shown(json!([]), json!("/account/delete")), false),
        (shown(Value::Null, json!("/session")), false),
        (shown(json!([]), Value::Null), false),
    ] {
        let fills = filled();
        fills.arm("click", WORDS);
        let step = press(&fills, &mouse("mousePressed", "S"), Some(answer.clone()));
        assert_eq!(held(&step), !sent, "{answer}");
    }
}

#[test]
fn after_a_press_guard_could_not_check_no_other_page_is_quiet() {
    let right = json!({"type": "mousePressed", "x": 1, "y": 1, "button": "right"});
    for unclear in [
        command("Input.dispatchMouseEvent", "S", right),
        command(
            "Input.dispatchTouchEvent",
            "S",
            json!({"type": "touchStart"}),
        ),
    ] {
        let fills = filled();
        fills.arm("click", WORDS);
        assert!(held(&press(&fills, &unclear, form("Sign in", &[]))));
        assert!(!fills.typed_on(Some(SITE)));
        let again = press(&fills, &mouse("mousePressed", "S"), form("Sign in", &[]));
        assert!(held(&again));
    }
}
