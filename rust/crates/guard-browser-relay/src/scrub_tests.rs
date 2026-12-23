//! What the scrub finds beyond the value's plain spellings, with synthetic secrets.

use serde_json::{json, Value};

use crate::scrub::{clean_message, Scrub};

const NAME: &str = "{{guard:demo}}";

fn cleaned(value: &str, message: &str) -> Option<Value> {
    clean_message(&[Scrub::new(NAME, value)], message)
        .map(|message| serde_json::from_str(&message).unwrap())
}

#[test]
fn json_inside_a_message_is_read_with_every_escape_a_writer_may_choose() {
    let value = "demo/word+42";
    for spelling in [
        r"demo\/word+42",
        r"demo\u002fword\u002B42",
        r"\u0064\u0065\u006d\u006f\u002f\u0077\u006f\u0072\u0064+42",
    ] {
        let body = format!(r#"{{"field":"{spelling}","next":"a\/b"}}"#);
        let want = format!(r#"{{"field":"{NAME}","next":"a\/b"}}"#);
        assert_eq!(
            cleaned(value, &json!({"result": {"body": body}}).to_string()),
            Some(json!({"result": {"body": want}})),
            "{spelling}"
        );
        let twice = Value::from(body).to_string();
        let answer = cleaned(value, &json!({"result": twice}).to_string()).unwrap();
        assert!(answer["result"].as_str().unwrap().contains(NAME));
        assert!(!answer["result"].as_str().unwrap().contains("42"));
    }
    // One answer may hold it at two depths.
    let inner = r#"{"field":"demo\/word+42"}"#;
    let both = format!("{inner} {}", Value::from(inner));
    let answer = cleaned(value, &json!({"result": both}).to_string()).unwrap();
    assert_eq!(answer["result"].as_str().unwrap().matches(NAME).count(), 2);
    // Text that only looks escaped is left alone.
    for other in [r"C:\users\demo", r"\u12", r"\ud83d", r"a\/b \u0041"] {
        let message = json!({"result": other}).to_string();
        assert_eq!(cleaned(value, &message), None, "{other}");
    }
}

#[test]
fn a_value_of_digits_is_removed_when_a_script_returns_a_number() {
    let answer = |value: Value| json!({"result": {"value": value}}).to_string();
    let hidden = Some(json!({"result": {"value": NAME}}));
    assert_eq!(cleaned("48151623", &answer(json!(48_151_623))), hidden);
    assert_eq!(cleaned("48151623", &answer(json!(48_151_623.0))), hidden);
    // A number loses the zeros in front, and its description does too.
    assert_eq!(cleaned("00481516", &answer(json!(481_516))), hidden);
    assert_eq!(cleaned("00481516", &answer(json!("481516"))), hidden);
    assert_eq!(cleaned("4815.1623", &answer(json!(4_815.162_3))), hidden);
    for other in [json!(48_151_624), json!(4_815), json!("room 481516")] {
        assert_eq!(cleaned("00481516", &answer(other.clone())), None, "{other}");
    }
    assert_eq!(cleaned("demo-word-42", &answer(json!(42))), None);
}

#[test]
fn a_message_full_of_the_value_is_cleaned_in_one_pass() {
    // Quadratic work over this many places would take minutes.
    let value = "Synthetic-word-42";
    let text = format!("{value} ").repeat(100_000);
    let message = json!({"method": "Runtime.consoleAPICalled", "params": {"text": text}});
    let cleaned = cleaned(value, &message.to_string()).unwrap();
    let text = cleaned["params"]["text"].as_str().unwrap();
    assert!(!text.contains(value));
    assert_eq!(text.matches(NAME).count(), 100_000);
}

#[test]
fn the_number_that_pairs_an_answer_with_its_request_stays() {
    let message = json!({"id": 482_913, "result": {"id": 482_913, "text": "code 482913"}});
    let cleaned = cleaned("482913", &message.to_string()).unwrap();
    assert_eq!(cleaned["id"], 482_913);
    assert!(!cleaned["result"].to_string().contains("482913"));
}

#[test]
fn a_form_that_mixes_its_two_spaces_is_cleaned() {
    let value = "Synthetic pass word/42";
    for spelling in [
        "Synthetic+pass%20word%2F42",
        "Synthetic%20pass+word%2f42",
        "Synthetic+pass+word%2F42",
        "Synthetic%20pass%20word%2F42",
    ] {
        let message = json!({"body": format!("q=a+b&p={spelling}&r=c%2Bd")});
        assert_eq!(
            cleaned(value, &message.to_string()),
            Some(json!({"body": format!("q=a+b&p={NAME}&r=c%2Bd")})),
            "{spelling}"
        );
    }
    // Without a space in the value, a plus sign is only a plus sign.
    let message = json!({"body": "p=Synthetic%20pass%2F42"});
    assert_eq!(cleaned("Synthetic+pass/42", &message.to_string()), None);
}

#[test]
fn a_percent_escaped_value_is_removed_in_every_spelling() {
    let value = "Synthetic pass+word/42";
    let every: String = value.bytes().map(|byte| format!("%{byte:02x}")).collect();
    for spelling in [
        "Synthetic%20pass%2Bword%2F42",
        "Synthetic%20pass%2bword%2F42",
        "Synthetic+pass%2bword%2F42",
        "Synthetic%2520pass%252Bword%252f42",
        &every,
    ] {
        let message = json!({"result": {"url": format!("/a%20b?x={spelling}&y=%41")}});
        assert_eq!(
            cleaned(value, &message.to_string()),
            Some(json!({"result": {"url": format!("/a%20b?x={NAME}&y=%41")}})),
            "{spelling}"
        );
    }
    // Inside JSON inside a message, with the slash escaped both ways.
    let body = r#"{"a":"Synthetic%20pass%2bword\/42","b":"Synthetic%20pass%2bword%2f42"}"#;
    let message = json!({"result": body}).to_string();
    let answer = cleaned(value, &message).unwrap();
    assert_eq!(
        answer["result"],
        format!(r#"{{"a":"{NAME}","b":"{NAME}"}}"#)
    );
    // More than one byte for one letter, and a value that looks escaped itself.
    let accented = json!({"result": "x=d%c3%A9mo-word"}).to_string();
    assert_eq!(
        cleaned("d\u{e9}mo-word", &accented),
        Some(json!({"result": format!("x={NAME}")}))
    );
    let odd = json!({"result": r"ab%41cd\/ef"}).to_string();
    assert_eq!(cleaned("ab%41cd/ef", &odd), Some(json!({"result": NAME})));
    for other in ["100% sure %zz %2", "%c3%28 %ff", "/a%2Fb%41"] {
        assert_eq!(
            cleaned(value, &json!({"result": other}).to_string()),
            None,
            "{other}"
        );
    }
}

#[test]
fn a_base64_value_is_removed_when_an_address_escapes_it() {
    use base64::Engine;
    let value = "demo?~word>>42??";
    let plain = base64::engine::general_purpose::STANDARD.encode(value);
    assert!(plain.contains(['/', '+']));
    let escaped = plain.replace('/', "%2F").replace('+', "%2b");
    let message = json!({"result": escaped}).to_string();
    assert_ne!(cleaned(value, &message), None);
}

#[test]
fn a_url_safe_base64_value_is_removed_at_every_alignment() {
    use base64::engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD};
    use base64::Engine;
    let value = "demo?~word>>42??";
    for lead in ["", "a", "ab"] {
        let text = format!("{lead}{value}");
        for encoded in [URL_SAFE.encode(&text), URL_SAFE_NO_PAD.encode(&text)] {
            assert!(encoded.contains(['-', '_']), "{encoded}");
            let message = json!({"result": encoded}).to_string();
            let done = cleaned(value, &message).expect("the value is removed");
            assert!(!done.to_string().contains(&encoded), "{encoded}");
        }
    }
}
