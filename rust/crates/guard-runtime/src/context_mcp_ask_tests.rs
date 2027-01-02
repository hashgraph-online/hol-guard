use serde_json::{json, Value};

use super::{answer, Session};

const QUESTION: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn session(enabled: &dyn Fn() -> bool) -> Session<'_> {
    Session {
        clusters_enabled: Some(enabled),
        asker: "process".to_owned(),
        ..Session::default()
    }
}

fn names(reply: &Value) -> Vec<&str> {
    (reply["tools"].as_array().unwrap().iter())
        .map(|tool| tool["name"].as_str().unwrap())
        .collect()
}

fn call(name: &str, arguments: Value) -> Value {
    json!({"op":"call","name":name,"arguments":arguments})
}

#[test]
fn question_tools_appear_without_a_code_only_when_a_person_turned_them_on() {
    for (asks, expected) in [
        (false, vec!["get_context_status"]),
        (
            true,
            vec!["ask_cluster", "read_cluster_answer", "get_context_status"],
        ),
    ] {
        let mut ask = |message: Value| {
            assert_eq!(message, json!({"action":"discover"}), "nothing is paired");
            Ok(json!({"available":true,"asks":asks}))
        };
        let reply = answer(&json!({"op":"tools"}), &mut session(&|| true), &mut ask);
        assert_eq!(names(&reply), expected);
    }
}

#[test]
fn a_question_sends_only_its_text_and_never_starts_a_pairing() {
    let mut sent = Vec::new();
    let mut ask = |message: Value| {
        sent.push(message);
        Ok(json!({"status":"asked","question_id":QUESTION}))
    };
    let request = call("ask_cluster", json!({"text":"Plan dinners"}));
    let reply = answer(&request, &mut session(&|| true), &mut ask);
    assert!(reply["text"].as_str().unwrap().contains(QUESTION));
    assert_eq!(
        sent,
        [json!({"action":"ask_cluster","arguments":{"text":"Plan dinners"},"asker":"process"})]
    );
}

#[test]
fn each_process_asks_under_its_own_random_name() {
    let (one, two) = (super::asker(), super::asker());
    assert_eq!(one.len(), 32);
    assert_ne!(one, two);
}

#[test]
fn a_question_without_permission_is_refused() {
    let mut ask = |_: Value| Err("native_context_assistance_context_scope_denied".to_owned());
    let request = call("ask_cluster", json!({"text":"Plan dinners"}));
    let reply = answer(&request, &mut session(&|| true), &mut ask);
    let text: Value = serde_json::from_str(reply["text"].as_str().unwrap()).unwrap();
    assert_eq!(text["ok"], false);
}

#[test]
fn reading_waits_for_the_answers() {
    let mut left = 1;
    let mut ask = |_: Value| {
        left -= 1;
        Ok(json!({"status": if left < 0 { "done" } else { "answering" }}))
    };
    let request = call("read_cluster_answer", json!({"question_id":QUESTION}));
    let mut waits = session(&|| true);
    waits.answer_wait = std::time::Duration::from_secs(5);
    let reply = answer(&request, &mut waits, &mut ask);
    assert!(reply["text"].as_str().unwrap().contains("done"));
    assert_eq!(left, -1);
    left = 1;
    let mut ask = |_: Value| {
        left -= 1;
        Ok(json!({"status":"answering"}))
    };
    answer(&request, &mut session(&|| true), &mut ask);
    assert_eq!(left, 0, "a call past its limit returns what it has");
}

#[test]
fn a_follow_up_id_is_optional() {
    let mut ask = |_: Value| -> Result<Value, String> { panic!("catalog asked the resident") };
    let catalog = answer(&json!({"op":"catalog"}), &mut Session::default(), &mut ask);
    let tool = (catalog["tools"].as_array().unwrap().iter())
        .find(|tool| tool["name"] == "ask_cluster")
        .unwrap();
    assert_eq!(tool["input_schema"]["required"], json!(["text"]));
}

#[test]
fn an_ended_pairing_keeps_the_question_tools() {
    for asks in [true, false] {
        let mut ask = |message: Value| match message["action"].as_str() {
            Some("discover") => Ok(json!({"available":true,"asks":asks})),
            _ => Err("native_context_assistance_context_scope_denied".to_owned()),
        };
        let mut paired = session(&|| true);
        paired.credential = Some("a".repeat(64));
        let reply = answer(&json!({"op":"tools"}), &mut paired, &mut ask);
        let expected: &[&str] = if asks {
            &["ask_cluster", "read_cluster_answer"]
        } else {
            &[]
        };
        assert_eq!(names(&reply), expected);
    }
}
