use std::collections::HashMap;

use serde_json::{json, Value};

use crate::turn::{Heard, Now, Side};
use crate::turn_replay::{hide_passed_pages, kept_part};

const CODE: &str = "481-planted-552";

#[test]
fn a_kept_event_holds_no_word_of_the_page() {
    let event = json!({"method": "Page.frameNavigated", "sessionId": "S1", "params": {"frame": {
        "id": "F1", "name": CODE, "urlFragment": CODE, "somethingNew": CODE,
        "url": format!("https://{CODE}:{CODE}@app.example.com:8443/home?code={CODE}#{CODE}")},
        "alsoNew": {"text": CODE}}});
    let kept = kept_part(&event.to_string()).unwrap();
    assert!(!kept.to_string().contains(CODE), "{kept}");
    let frame = &kept["params"]["frame"];
    assert_eq!(frame["url"], "https://app.example.com:8443/home");
    assert_eq!(kept["sessionId"], "S1");
    let console = json!({"method": "Runtime.consoleAPICalled", "params": {"args": [CODE]}});
    assert_eq!(kept_part(&console.to_string()), None);
    // Guard's own world in the page.
    let world = json!({"method": "Runtime.executionContextCreated",
        "params": {"context": {"id": 7, "name": "hol-guard-turn"}}});
    assert_eq!(kept_part(&world.to_string()), None);
}

#[test]
fn a_sign_in_link_the_person_passed_through_is_not_told() {
    let moved = |frame: &str, url: String| json!({"method": "Page.frameNavigated", "params": {"frame": {"id": frame, "url": url}}});
    let mut events = vec![
        moved("F1", format!("https://app.example.com/magic/{CODE}")),
        json!({"method": "Target.targetInfoChanged", "params": {"targetInfo": {
            "targetId": "F1", "url": format!("https://app.example.com/magic/{CODE}")}}}),
        moved("F2", format!("https://app.example.com/popup/{CODE}")),
        json!({"method": "Target.targetDestroyed", "params": {"targetId": "F2"}}),
        moved("F1", "https://app.example.com/account".to_owned()),
        json!({"method": "Target.targetInfoChanged", "params": {"targetInfo": {
            "targetId": "F1", "url": "https://app.example.com/account"}}}),
    ];
    hide_passed_pages(&mut events);
    let told = serde_json::to_string(&events).unwrap();
    assert!(!told.contains(CODE), "{told}");
    assert_eq!(
        events[0]["params"]["frame"]["url"],
        "https://app.example.com/"
    );
    assert_eq!(
        events[4]["params"]["frame"]["url"],
        "https://app.example.com/account"
    );
}

/// A page may close with frames in it, and a browser may name the page only by its connection.
#[test]
fn a_sign_in_link_in_a_page_that_closed_is_not_told() {
    let link = |id: &str, parent: Value, session: &str| {
        let url = format!("https://app.example.com/magic/{CODE}");
        let frame = json!({"id": id, "parentId": parent, "url": url});
        json!({"method": "Page.frameNavigated", "sessionId": session, "params": {"frame": frame}})
    };
    let closings = [
        json!({"method": "Target.detachedFromTarget", "params": {"sessionId": "S1"}}),
        json!({"method": "Target.targetDestroyed", "params": {"targetId": "F1"}}),
        json!({"method": "Page.frameDetached", "sessionId": "S1", "params": {"frameId": "F1"}}),
        json!({"method": "Page.frameNavigated", "sessionId": "S1", "params": {
            "frame": {"id": "F1", "url": "https://app.example.com/account"}}}),
    ];
    for closing in closings {
        let mut events = vec![
            json!({"method": "Target.attachedToTarget", "params": {"sessionId": "S1", "targetInfo": {
                "targetId": "F1", "url": format!("https://app.example.com/magic/{CODE}")}}}),
            link("F1", Value::Null, "S1"),
            link("F2", json!("F1"), "S1"),
            // A frame of another site has a connection of its own.
            link("F3", json!("F2"), "S2"),
            closing,
        ];
        hide_passed_pages(&mut events);
        let told = serde_json::to_string(&events).unwrap();
        assert!(!told.contains(CODE), "{told}");
    }
    // While the page is open the driver can read its address anyway.
    let mut open = vec![link("F1", Value::Null, "S1"), link("F2", json!("F1"), "S1")];
    hide_passed_pages(&mut open);
    assert!(serde_json::to_string(&open).unwrap().contains(CODE));
}

/// A driver may use one id for two commands. Both answers belong to the turn.
#[test]
fn every_command_a_turn_overtook_is_answered_as_waiting() {
    let (side, before) = (Side::default(), Now::default());
    side.catch_up(before.next(true), &HashMap::from([(7, 2)]));
    let after = before.next(true).next(false);
    let answer = json!({"id": 7, "result": {"value": CODE}}).to_string();
    for _ in 0..2 {
        assert!(matches!(
            side.hear(after, &answer, Some(7)),
            Heard::Instead(_)
        ));
    }
    assert_eq!(side.hear(after, &answer, Some(7)), Heard::Pass);
}

#[test]
fn too_much_to_keep_ends_the_connection() {
    let (side, now) = (Side::default(), Now::default().next(true));
    let long = "a".repeat(1 << 20);
    let event = json!({"method": "Page.frameNavigated", "params": {"frame": {"id": long}}});
    let heard: Vec<Heard> = (0..9)
        .map(|_| side.hear(now, &event.to_string(), None))
        .collect();
    assert_eq!(heard.last(), Some(&Heard::TooMuch));
    assert_eq!(heard[0], Heard::Nothing);
}
