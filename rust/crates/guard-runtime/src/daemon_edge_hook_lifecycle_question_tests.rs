use serde_json::json;

use super::super::{question, settled, Settled};
use super::{object, Value};

#[test]
fn only_an_ask_user_question_call_is_the_question() {
    let bash = object(json!({"tool_name": "Bash", "tool_input": {}}));
    assert_eq!(question(&bash), None);
    let asked = object(json!({
        "tool_name": " AskUserQuestion ",
        "tool_input": {"questions": []},
        "tool_response": {"answers": {"Allow?": "Allow once"}, "note": "n"},
    }));
    let built = question(&asked).unwrap();
    assert_eq!(built["event"], json!("PostToolUse"));
    assert_eq!(built["tool_name"], json!(" AskUserQuestion "));
    assert_eq!(built["tool_response"], json!({"note": "n"}));
    assert_eq!(built["response_answers"], json!([["Allow?", "Allow once"]]));
}

#[test]
fn a_response_without_an_answers_map_has_no_pairs() {
    let asked = object(json!({"tool_name": "askuserquestion", "tool_response": "done"}));
    let built = question(&asked).unwrap();
    assert_eq!(built["tool_response"], json!("done"));
    assert_eq!(built["tool_input"], Value::Null);
    assert_eq!(built["response_answers"], Value::Null);
}

#[test]
fn answers_to_distinct_questions_are_projected() {
    let asked = object(json!({
        "tool_name": "AskUserQuestion",
        "tool_response": {"answers": {"a": "1", "b": "2"}},
    }));
    let built = question(&asked).unwrap();
    assert_eq!(built["response_answers"], json!([["a", "1"], ["b", "2"]]));
    assert_eq!(built["tool_response"], json!({}));
}

#[test]
fn questions_that_normalize_to_the_same_text_are_left_to_the_review() {
    let asked = object(json!({
        "tool_name": "AskUserQuestion",
        "tool_response": {"answers": {"Example text": "1", " EXAMPLE\nTEXT ": "2"}},
    }));
    assert_eq!(question(&asked), None);
}

#[test]
fn the_reply_is_read_as_the_python_settlement_read_it() {
    assert_eq!(settled(&json!({"outcome": "none"})), None);
    assert_eq!(
        settled(&json!({"outcome": "unseen"})),
        Some(Settled::Answered)
    );
    assert_eq!(
        settled(&json!({"outcome": "unanswered"})),
        Some(Settled::Answered)
    );
    assert_eq!(settled(&json!({"outcome": "unseen", "extra": 1})), None);
    assert_eq!(settled(&json!({"outcome": 1})), None);
    let save = json!({
        "outcome": "save",
        "artifact_id": "a",
        "pending_artifact_hash": "h",
        "reason": "r",
        "source": "s",
        "plan": {},
    });
    let Some(Settled::Save(fields)) = settled(&save) else {
        panic!("save expected");
    };
    assert_eq!(
        Value::Object(fields),
        json!({"artifact_id": "a", "pending_artifact_hash": "h", "reason": "r", "source": "s", "plan": {}})
    );
    let mut empty = save.clone();
    empty["reason"] = json!("");
    assert_eq!(settled(&empty), None);
    let mut extra = save;
    extra["more"] = json!(true);
    assert_eq!(settled(&extra), None);
}
