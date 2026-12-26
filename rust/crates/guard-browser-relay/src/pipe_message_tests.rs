use super::*;

fn read(text: &str) -> Members<'_> {
    Members::read(text.as_bytes()).expect("an object")
}

#[test]
fn the_routing_members_are_found_and_nested_ones_are_not_mistaken_for_them() {
    let message = read(
        r#"{"method":"Target.attachedToTarget","params":{"sessionId":"child","targetInfo":{"title":"a \"}, b\\"}},"sessionId":"parent"}"#,
    );
    assert_eq!(message.string("method"), Some("Target.attachedToTarget"));
    assert_eq!(message.string("sessionId"), Some("parent"));
    assert!(message.value("id").is_none());
    let params = Members::read(message.value("params").unwrap()).unwrap();
    assert_eq!(params.string("sessionId"), Some("child"));
}

#[test]
fn a_reply_gets_its_own_id_back_and_keeps_every_other_byte() {
    // Half of a surrogate pair, which a full decode refuses.
    let text = r#"{"id":41,"result":{"value":"\ud83d","n":[1.50,-0]},"sessionId":"S"}"#;
    assert_eq!(
        read(text).rewritten(Some("7"), true),
        br#"{"id":7,"result":{"value":"\ud83d","n":[1.50,-0]}}"#
    );
    assert_eq!(read(text).rewritten(None, false), text.as_bytes());
    assert_eq!(
        read(r#" { "sessionId" : "S" , "id" : 1 } "#).rewritten(None, true),
        br#"{"id":1}"#
    );
    assert_eq!(read("{}").rewritten(None, true), b"{}");
}

#[test]
fn broken_text_is_refused_without_a_panic() {
    for text in [
        "",
        "[]",
        "{",
        r#"{"a"}"#,
        r#"{"a":}"#,
        r#"{"a":1"#,
        r#"{"a":"\"#,
        r#"{"a":[1}"#,
        r#"{"a":1 2}"#,
        r#"{a:1}"#,
        "7",
    ] {
        assert!(Members::read(text.as_bytes()).is_none(), "{text:?}");
    }
    assert!(read(r#"{"sessionId":"a\u0062"}"#)
        .string("sessionId")
        .is_none());
}
