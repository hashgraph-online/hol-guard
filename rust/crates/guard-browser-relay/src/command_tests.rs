use serde_json::{json, Value};

use crate::command::{
    facts, hold_reply, note_forwarded, parse_command, CommandError, CommandFacts, RelayDecider,
    RelayDecision, MAX_DESTINATION_BYTES,
};
use crate::targets::Tracker;

fn page_on(url: &str) -> Tracker {
    let mut tracker = Tracker::for_page("P1");
    tracker.observe(
        "Page.frameNavigated",
        &json!({"frame": {"id": "F1", "url": url}}),
        None,
    );
    tracker
}

#[test]
fn a_command_is_parsed_with_its_session_and_params() {
    let command =
        parse_command(r#"{"id":4,"method":"Network.getCookies","sessionId":"S1","params":{"urls":["https://a.test"]}}"#)
            .unwrap();
    assert_eq!(
        (
            command.id,
            command.method.as_str(),
            command.session_id.as_deref()
        ),
        (4, "Network.getCookies", Some("S1"))
    );
    assert_eq!(command.params["urls"][0], "https://a.test");
    assert!(parse_command(r#"{"id":5,"method":"Page.enable"}"#)
        .unwrap()
        .params
        .is_empty());
}

#[test]
fn a_message_that_cannot_be_answered_is_refused() {
    for (text, error) in [
        ("nope", CommandError::NotJson),
        ("[1]", CommandError::NotObject),
        (r#"{"method":"Page.enable"}"#, CommandError::MissingId),
        (
            r#"{"id":-1,"method":"Page.enable"}"#,
            CommandError::MissingId,
        ),
        (
            r#"{"id":"1","method":"Page.enable"}"#,
            CommandError::MissingId,
        ),
        (r#"{"id":1}"#, CommandError::InvalidMethod),
        (r#"{"id":1,"method":"enable"}"#, CommandError::InvalidMethod),
        (
            r#"{"id":1,"method":"Page.en able"}"#,
            CommandError::InvalidMethod,
        ),
        (
            r#"{"id":1,"method":"Page.enable","sessionId":7}"#,
            CommandError::InvalidSession,
        ),
        (
            r#"{"id":1,"method":"Page.enable","params":[]}"#,
            CommandError::InvalidParams,
        ),
    ] {
        assert_eq!(parse_command(text), Err(error), "{text}");
    }
}

#[test]
fn a_url_bearing_command_is_decided_on_its_destination() {
    let tracker = page_on("https://docs.example.com/");
    let navigate = parse_command(
        r#"{"id":1,"method":"Page.navigate","params":{"url":"https://Shop.Example.com/x"}}"#,
    )
    .unwrap();
    assert_eq!(
        facts(&navigate, &tracker),
        CommandFacts {
            method: "Page.navigate".to_owned(),
            site: Some("https://shop.example.com".to_owned()),
            url_bearing: true,
            destination: Some("https://Shop.Example.com/x".to_owned()),
            script_hashes: Vec::new(),
            params_digest: "a5f00e097d98ee043e65112bc5e3d252377aae1443cc58ef2fa8409242e70e50"
                .to_owned(),
            page_site: None,
            input_release: false,
            error_page: false,
            moving: None,
        }
    );
    let blank =
        parse_command(r#"{"id":2,"method":"Target.createTarget","params":{"url":"about:blank"}}"#)
            .unwrap();
    assert_eq!(facts(&blank, &tracker).site, None);
    assert_eq!(
        facts(&blank, &tracker).destination.as_deref(),
        Some("about:blank")
    );
}

#[test]
fn an_oversized_destination_keeps_its_site_but_is_not_carried() {
    let tracker = page_on("https://docs.example.com/");
    let long = format!(
        "https://shop.example.com/{}",
        "a".repeat(MAX_DESTINATION_BYTES)
    );
    let navigate = parse_command(
        &json!({"id": 1, "method": "Page.navigate", "params": {"url": long}}).to_string(),
    )
    .unwrap();
    let decided = facts(&navigate, &tracker);
    assert_eq!(
        (decided.site.as_deref(), decided.destination),
        (Some("https://shop.example.com"), None)
    );
    let shot = parse_command(
        r#"{"id":2,"method":"Page.captureScreenshot","params":{"url":"https://shop.example.com/"}}"#,
    )
    .unwrap();
    assert_eq!(facts(&shot, &tracker).destination, None);
}

#[test]
fn other_commands_use_the_current_origin_until_a_forwarded_navigation() {
    let mut tracker = page_on("https://docs.example.com/");
    let shot = parse_command(r#"{"id":1,"method":"Page.captureScreenshot"}"#).unwrap();
    assert_eq!(
        facts(&shot, &tracker).site.as_deref(),
        Some("https://docs.example.com")
    );
    let navigate = parse_command(
        r#"{"id":2,"method":"Page.navigate","params":{"url":"https://shop.example.com/"}}"#,
    )
    .unwrap();
    note_forwarded(&navigate, &mut tracker);
    assert_eq!(facts(&shot, &tracker).site, None);
    let reload = parse_command(r#"{"id":3,"method":"Page.reload"}"#).unwrap();
    let mut tracker = page_on("https://docs.example.com/");
    note_forwarded(&reload, &mut tracker);
    assert_eq!(facts(&shot, &tracker).site, None);
}

#[test]
fn a_command_naming_an_unplaced_context_object_or_node_has_no_site() {
    let tracker = page_on("https://docs.example.com/");
    for text in [
        r#"{"id":1,"method":"Runtime.evaluate","params":{"expression":"1","uniqueContextId":"u-1"}}"#,
        r#"{"id":2,"method":"Runtime.callFunctionOn","params":{"functionDeclaration":"f","objectId":"o-1"}}"#,
        r#"{"id":3,"method":"DOM.focus","params":{"nodeId":7}}"#,
        r#"{"id":4,"method":"DOM.setFileInputFiles","params":{"files":[],"backendNodeId":9}}"#,
        r#"{"id":5,"method":"DOM.getContentQuads","params":{"frameId":"F1","objectId":"o-2"}}"#,
        r#"{"id":7,"method":"Runtime.awaitPromise","params":{"promiseObjectId":"o-3","returnByValue":true}}"#,
        r#"{"id":8,"method":"Runtime.queryObjects","params":{"prototypeObjectId":"o-4"}}"#,
        r#"{"id":9,"method":"Debugger.evaluateOnCallFrame","params":{"callFrameId":"c-1","expression":"1"}}"#,
        r#"{"id":10,"method":"Debugger.setVariableValue","params":{"callFrameId":"c-1","scopeNumber":0}}"#,
        r#"{"id":11,"method":"DOM.pushNodesByBackendIdsToFrontend","params":{"backendNodeIds":[1]}}"#,
    ] {
        let command = parse_command(text).unwrap();
        assert_eq!(facts(&command, &tracker).site, None, "{text}");
    }
    let plain =
        parse_command(r#"{"id":6,"method":"Runtime.evaluate","params":{"expression":"1"}}"#)
            .unwrap();
    assert_eq!(
        facts(&plain, &tracker).site.as_deref(),
        Some("https://docs.example.com")
    );
}

#[test]
fn the_hold_reply_is_the_protocol_error_with_the_session_and_no_control_characters() {
    let command =
        parse_command(r#"{"id":9,"method":"Network.getCookies","sessionId":"S1"}"#).unwrap();
    let reply: Value =
        serde_json::from_str(&hold_reply(&command, "cookie read\nneeds review")).unwrap();
    assert_eq!(
        reply,
        json!({"id": 9, "sessionId": "S1", "error": {"code": -32000, "message": "Held by HOL Guard: cookie readneeds review"}})
    );
    let plain = parse_command(r#"{"id":1,"method":"Page.enable"}"#).unwrap();
    let reply: Value = serde_json::from_str(&hold_reply(&plain, &"x".repeat(500))).unwrap();
    assert!(reply.get("sessionId").is_none());
    assert_eq!(
        reply["error"]["message"].as_str().unwrap().len(),
        "Held by HOL Guard: ".len() + 120
    );
}

#[test]
fn a_decider_sees_only_the_facts() {
    struct HoldNoSite;
    impl RelayDecider for HoldNoSite {
        fn decide(&mut self, facts: &CommandFacts) -> RelayDecision {
            match facts.site {
                Some(_) => RelayDecision::Forward,
                None => RelayDecision::Hold {
                    reason: "no site".to_owned(),
                },
            }
        }
    }
    let tracker = Tracker::for_browser();
    let command = parse_command(r#"{"id":1,"method":"Storage.getCookies"}"#).unwrap();
    assert_eq!(
        HoldNoSite.decide(&facts(&command, &tracker)),
        RelayDecision::Hold {
            reason: "no site".to_owned()
        }
    );
}

#[test]
fn a_forwarded_page_disable_leaves_the_page_without_a_site() {
    let mut tracker = page_on("https://docs.example.com/");
    let disable = parse_command(r#"{"id":1,"method":"Page.disable"}"#).unwrap();
    note_forwarded(&disable, &mut tracker);
    let shot = parse_command(r#"{"id":2,"method":"Page.captureScreenshot"}"#).unwrap();
    assert_eq!(facts(&shot, &tracker).site, None);
}

#[test]
fn the_params_digest_changes_with_the_script() {
    let tracker = page_on("https://docs.example.com/");
    let digest = |expression: &str| {
        let command = parse_command(
            &json!({"id": 1, "method": "Runtime.evaluate", "params": {"expression": expression}})
                .to_string(),
        )
        .unwrap();
        facts(&command, &tracker).params_digest
    };
    assert_eq!(digest("1 + 1"), digest("1 + 1"));
    assert_ne!(digest("1 + 1"), digest("fetch('/x')"));
    assert_eq!(digest("1 + 1").len(), 64);
}

#[test]
fn a_reload_naming_a_child_frame_still_marks_the_page() {
    let mut tracker = page_on("https://docs.example.com/");
    tracker.observe(
        "Page.frameNavigated",
        &json!({"frame": {"id": "F2", "parentId": "F1", "url": "https://ads.example.net/"}}),
        None,
    );
    let reload =
        parse_command(r#"{"id":1,"method":"Page.reload","params":{"frameId":"F2"}}"#).unwrap();
    note_forwarded(&reload, &mut tracker);
    let shot = parse_command(r#"{"id":2,"method":"Page.captureScreenshot"}"#).unwrap();
    assert_eq!(facts(&shot, &tracker).site, None);
}

#[test]
fn a_command_naming_an_object_still_reports_the_page_it_runs_in() {
    let tracker = page_on("https://docs.example.com/");
    let call = parse_command(
        r#"{"id":1,"method":"Runtime.callFunctionOn","params":{"objectId":"7","functionDeclaration":"x"}}"#,
    )
    .unwrap();
    let facts = facts(&call, &tracker);
    assert_eq!(facts.site, None);
    assert_eq!(facts.page_site.as_deref(), Some("https://docs.example.com"));
}

#[test]
fn only_the_letting_go_half_of_an_input_is_a_release() {
    let tracker = page_on("https://docs.example.com/");
    let release = |method: &str, kind: &str| {
        let text = json!({"id": 1, "method": method, "params": {"type": kind}}).to_string();
        facts(&parse_command(&text).unwrap(), &tracker).input_release
    };
    for (method, kind) in [
        ("Input.dispatchKeyEvent", "keyUp"),
        ("Input.dispatchMouseEvent", "mouseReleased"),
        ("Input.dispatchTouchEvent", "touchEnd"),
    ] {
        assert!(release(method, kind), "{method} {kind}");
    }
    for (method, kind) in [
        ("Input.dispatchKeyEvent", "keyDown"),
        ("Input.dispatchKeyEvent", "char"),
        ("Input.dispatchMouseEvent", "mousePressed"),
        ("Input.insertText", "keyUp"),
        ("Runtime.evaluate", "keyUp"),
    ] {
        assert!(!release(method, kind), "{method} {kind}");
    }
}

#[test]
fn a_load_under_way_covers_only_commands_on_the_page_itself() {
    let mut tracker = page_on("https://shop.example.com/");
    let context = |id: u32, frame: &str| {
        json!({"context": {"id": id, "origin": "https://shop.example.com",
            "auxData": {"frameId": frame, "isDefault": true}}})
    };
    let child = json!({"frame": {"id": "F2", "parentId": "F1", "url": "https://ads.example.net/"}});
    tracker.observe("Page.frameNavigated", &child, None);
    tracker.observe("Runtime.executionContextCreated", &context(1, "F1"), None);
    tracker.observe("Runtime.executionContextCreated", &context(2, "F2"), None);
    let next = json!({"frameId": "F1", "url": "https://shop.example.com/mug"});
    tracker.observe("Page.frameStartedNavigating", &next, None);
    let moving = |params: &str| {
        let text = format!(r#"{{"id":1,"method":"Runtime.evaluate","params":{params}}}"#);
        facts(&parse_command(&text).unwrap(), &tracker)
            .moving
            .is_some()
    };
    assert!(moving(r#"{"expression":"1"}"#));
    assert!(moving(r#"{"expression":"1","contextId":1}"#));
    assert!(
        !moving(r#"{"expression":"1","contextId":2}"#),
        "a child frame"
    );
    assert!(
        !moving(r#"{"expression":"1","contextId":9}"#),
        "an unknown context"
    );
    let quads = |frame: &str| {
        let text = format!(
            r#"{{"id":1,"method":"Page.createIsolatedWorld","params":{{"frameId":"{frame}"}}}}"#
        );
        facts(&parse_command(&text).unwrap(), &tracker)
            .moving
            .is_some()
    };
    assert!(quads("F1"));
    assert!(!quads("F2"));
}
