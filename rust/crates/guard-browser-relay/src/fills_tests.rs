//! The matcher and the scrub on their own, with synthetic secrets.

use std::cell::RefCell;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde_json::{json, Value};
use zeroize::Zeroizing;

use crate::command::{parse_command, Command};
use crate::fills::{FillOrder, Fills, Step};

const NAME: &str = "{{guard:demo}}";
const VALUE: &str = "Synthetic pass+word/42";
const SITE: &str = "https://app.example.com";
const MASKED: &str = r#"["https://app.example.com",true]"#;

fn order(uses: usize) -> FillOrder {
    FillOrder {
        placeholder: NAME.to_owned(),
        site: SITE.to_owned(),
        value: Zeroizing::new(VALUE.to_owned()),
        uses,
    }
}

fn open(uses: usize) -> Fills {
    let fills = Fills::default();
    fills.open("call", vec![order(uses)]);
    fills
}

fn made(command: Value) -> Command {
    parse_command(&command.to_string()).unwrap()
}

fn insert(text: &str) -> Command {
    made(json!({"id": 7, "method": "Input.insertText", "sessionId": "S", "params": {"text": text}}))
}

fn key(kind: &str, character: char) -> Command {
    let mut params = json!({"type": kind, "key": character.to_string()});
    if kind == "keyDown" {
        params["text"] = json!(character.to_string());
    }
    made(json!({"id": 8, "method": "Input.dispatchKeyEvent", "params": params}))
}

fn step(fills: &Fills, command: &Command, site: &str, answer: Option<&str>) -> Step {
    fills.step(command, Some(site), &|_, _| answer.map(str::to_owned))
}

fn sent(step: &Step) -> Value {
    let Step::Send(text) = step else {
        panic!("nothing was typed: {step:?}");
    };
    serde_json::from_str(text).unwrap()
}

fn refused(step: &Step) -> String {
    let Step::Answer(text) = step else {
        panic!("not refused: {step:?}");
    };
    assert!(!text.contains(VALUE));
    let reply: Value = serde_json::from_str(text).unwrap();
    reply["error"]["message"].as_str().unwrap().to_owned()
}

#[test]
fn a_whole_placeholder_becomes_the_value_on_its_own_site() {
    let fills = open(1);
    let asked = RefCell::new(None);
    let step = fills.step(&insert(NAME), Some(SITE), &|session, _| {
        *asked.borrow_mut() = session.map(str::to_owned);
        Some(MASKED.to_owned())
    });
    assert_eq!(
        sent(&step),
        json!({"id": 7, "method": "Input.insertText", "sessionId": "S", "params": {"text": VALUE}})
    );
    assert_eq!(asked.into_inner().as_deref(), Some("S"));
    let filled = fills.close("call");
    assert_eq!((filled[0].placeholder.as_str(), filled[0].times), (NAME, 1));
}

#[test]
fn a_placeholder_typed_key_by_key_reaches_the_page_only_as_the_value() {
    let fills = open(1);
    let last = NAME.chars().count() - 1;
    for (index, character) in NAME.chars().enumerate() {
        let down = step(&fills, &key("keyDown", character), SITE, Some(MASKED));
        if index == last {
            assert_eq!(sent(&down)["params"], json!({"text": VALUE}));
        } else {
            assert_eq!(
                down,
                Step::Answer(json!({"id": 8, "result": {}}).to_string())
            );
        }
        let up = step(&fills, &key("keyUp", character), SITE, None);
        assert_eq!(up, Step::Answer(json!({"id": 8, "result": {}}).to_string()));
    }
    // An unrelated key is the driver's own.
    assert_eq!(step(&fills, &key("keyDown", 'a'), SITE, None), Step::Pass);
    assert_eq!(step(&fills, &key("keyUp", 'a'), SITE, None), Step::Pass);
}

#[test]
fn nothing_is_typed_off_the_bound_site_or_outside_a_password_field() {
    let other = "https://other.example.com";
    for (site, answer, says) in [
        (other, Some(MASKED), "another site"),
        (
            SITE,
            Some(r#"["https://other.example.com",true]"#),
            "another site",
        ),
        ("https://app.example.com:8443", Some(MASKED), "another site"),
        (
            SITE,
            Some(r#"["https://app.example.com",false]"#),
            "password field",
        ),
        (SITE, Some("nonsense"), "nothing was typed"),
        (SITE, None, "nothing was typed"),
    ] {
        let fills = open(1);
        let message = refused(&step(&fills, &insert(NAME), site, answer));
        assert!(message.contains(says), "{site} {answer:?}: {message}");
        assert_eq!(fills.close("call")[0].times, 0);
    }
    let fills = open(1);
    refused(&fills.step(&insert(NAME), None, &|_, _| Some(MASKED.to_owned())));
}

#[test]
fn an_order_ends_with_its_uses_and_with_its_call() {
    let fills = open(2);
    for _ in 0..2 {
        sent(&step(&fills, &insert(NAME), SITE, Some(MASKED)));
    }
    assert_eq!(step(&fills, &insert(NAME), SITE, Some(MASKED)), Step::Pass);
    fills.open("next", vec![order(1)]);
    assert_eq!(fills.close("next")[0].times, 0);
    assert!(fills.close("next").is_empty());
    assert_eq!(fills.close("call")[0].times, 2);
    assert_eq!(step(&fills, &insert(NAME), SITE, Some(MASKED)), Step::Pass);
}

#[test]
fn ordinary_typing_passes_while_an_order_is_open() {
    let fills = open(1);
    for text in ["hello", "{{guard:other}}", "", "demo"] {
        assert_eq!(
            step(&fills, &insert(text), SITE, None),
            Step::Pass,
            "{text}"
        );
    }
    // Typing that only starts like a placeholder arrives whole.
    assert_eq!(
        step(&fills, &key("keyDown", '{'), SITE, None),
        Step::Answer(json!({"id": 8, "result": {}}).to_string())
    );
    let kept = step(&fills, &key("keyDown", 'x'), SITE, None);
    assert_eq!(sent(&kept)["params"], json!({"text": "{x"}));
    let click = made(json!({"id": 9, "method": "Input.dispatchMouseEvent", "params": {}}));
    assert_eq!(step(&fills, &click, SITE, None), Step::Pass);
}

#[test]
fn the_value_is_removed_from_messages_in_every_form_it_takes() {
    let fills = open(1);
    assert_eq!(
        fills.clean_message(&json!({"id": 1, "result": VALUE}).to_string()),
        None
    );
    sent(&step(&fills, &insert(NAME), SITE, Some(MASKED)));
    for form in [
        VALUE.to_owned(),
        "Synthetic%20pass%2Bword%2F42".to_owned(),
        "Synthetic+pass%2Bword%2F42".to_owned(),
        STANDARD.encode(format!("user:{VALUE}")),
        STANDARD.encode(format!("ab:{VALUE}\n")),
        STANDARD.encode(VALUE),
    ] {
        let message = json!({"method": "Network.requestWillBeSent", "params": {"body": format!("p={form}&x=1"), "list": [form]}});
        let cleaned = fills.clean_message(&message.to_string()).expect(&form);
        assert!(!cleaned.contains(&form), "{form}: {cleaned}");
        assert!(serde_json::from_str::<Value>(&cleaned).is_ok());
    }
    let mut answer = json!({"content": [{"text": format!("typed {VALUE}")}], VALUE: 1});
    fills.clean(&mut answer);
    assert_eq!(
        answer,
        json!({"content": [{"text": format!("typed {NAME}")}], NAME: 1})
    );
    // The value stays out after its call ends, and other messages are left as they are.
    fills.close("call");
    assert!(fills
        .clean_message(&json!({"result": VALUE}).to_string())
        .is_some());
    assert_eq!(
        fills.clean_message(r#"{"id":2,"result":{"text":"Synthetic data"}}"#),
        None
    );
}

#[test]
fn a_value_with_quotes_and_lines_is_removed_from_json_inside_json() {
    let value = "a\"b\\c-Demo<9>&x";
    let fills = Fills::default();
    fills.open(
        "call",
        vec![FillOrder {
            value: Zeroizing::new(value.to_owned()),
            ..order(1)
        }],
    );
    sent(&step(&fills, &insert(NAME), SITE, Some(MASKED)));
    let inner = json!({"password": value}).to_string();
    let cleaned = fills
        .clean_message(&json!({"postData": inner}).to_string())
        .unwrap();
    assert_eq!(
        serde_json::from_str::<Value>(&cleaned).unwrap()["postData"],
        json!({"password": NAME}).to_string()
    );
    let page = json!({"html": "<p>a&quot;b\\c-Demo&lt;9&gt;&amp;x</p>"}).to_string();
    assert!(fills.clean_message(&page).unwrap().contains(NAME));
}

#[test]
fn a_picture_of_a_page_showing_the_value_is_held() {
    let shot = made(json!({"id": 3, "method": "Page.captureScreenshot"}));
    let fills = open(1);
    // Nothing has been typed yet, so the page is not asked.
    assert_eq!(step(&fills, &shot, SITE, None), Step::Pass);
    sent(&step(&fills, &insert(NAME), SITE, Some(MASKED)));
    let page = |draws: Option<&'static str>| {
        fills.step(&shot, Some(SITE), &|_, asked| {
            if asked.contains("'canvas'") {
                draws.map(str::to_owned)
            } else {
                Some("Welcome back".to_owned())
            }
        })
    };
    assert_eq!(page(Some("no")), Step::Pass);
    assert!(refused(&page(Some("yes"))).contains("cannot read what it shows"));
    assert!(refused(&page(None)).contains("could not check"));
    let shown = format!("Your password is {VALUE}");
    assert!(refused(&step(&fills, &shot, SITE, Some(&shown))).contains("cannot be captured"));
    assert!(refused(&step(&fills, &shot, SITE, None)).contains("could not check"));
}
