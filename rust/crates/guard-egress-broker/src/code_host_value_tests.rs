use super::{parse_json, Value};

#[test]
fn objects_keep_the_order_the_client_wrote() {
    let value = parse_json(br#"{"zeta": 1, "alpha": {"b": 2, "a": 3}}"#).expect("json");
    let keys: Vec<&str> = value
        .as_map()
        .expect("map")
        .iter()
        .map(|(key, _)| key.as_str())
        .collect();
    assert_eq!(keys, ["zeta", "alpha"]);
    let inner = value.get("alpha").expect("alpha");
    let keys: Vec<&str> = inner
        .as_map()
        .expect("map")
        .iter()
        .map(|(key, _)| key.as_str())
        .collect();
    assert_eq!(keys, ["b", "a"]);
}

#[test]
fn a_repeated_key_keeps_its_first_place_and_its_last_value() {
    let value = parse_json(br#"{"a": 1, "b": 2, "a": "last"}"#).expect("json");
    let entries = value.as_map().expect("map");
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0], ("a".to_owned(), Value::Str("last".to_owned())));
}

#[test]
fn numbers_are_numbers_and_truthiness_follows_python() {
    let value = parse_json(br#"[0, 1.5, "", "x", [], {}, null, false, true]"#).expect("json");
    let Value::List(items) = value else {
        panic!("list")
    };
    assert!(matches!(items[0], Value::Number(_)));
    let truthy: Vec<bool> = items.iter().map(Value::truthy).collect();
    assert_eq!(
        truthy,
        [false, true, false, true, false, false, false, false, true]
    );
}

#[test]
fn empty_and_malformed_bodies_read_as_nothing() {
    assert_eq!(parse_json(b""), None);
    assert_eq!(parse_json(b"{"), None);
    assert_eq!(parse_json(b"\xff\xfe"), None);
}
