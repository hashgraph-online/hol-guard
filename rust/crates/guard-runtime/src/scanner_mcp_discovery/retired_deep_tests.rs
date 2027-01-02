//! Native-owned replacements for the retired Python parser-history tests.
use base64::Engine;
use serde_json::{json, Value};

const SCHEMA: &str = "guard.scanner-mcp-discovery-session.v1";

fn call(value: Value) -> Option<Value> {
    let reply = crate::scanner_mcp_discovery_op::project(&serde_json::to_vec(&value).ok()?).ok()?;
    Some(reply["body"].clone())
}

fn begin(uri: &Value) -> Value {
    call(
        json!({"schema":SCHEMA,"operation":"begin","protocol":"2026-07-28",
        "version":"3.63.0","skill_uri":uri}),
    )
    .unwrap()
}

fn advance(state: &Value, bytes: &[u8]) -> Option<Value> {
    call(json!({"schema":SCHEMA,"operation":"advance","state":state,
        "capture_base64":base64::engine::general_purpose::STANDARD.encode(bytes)}))
}

fn fixture() -> Value {
    let rows: Vec<Value> = super::test_oracle(include_bytes!("../../hol-mcp-skill-pages.json.gz"));
    rows[0].clone()
}

fn deep() -> String {
    format!("{{\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{{\"fixture\":{}null{}}}}}\n",
        "[".repeat(160), "]".repeat(160))
}

fn framed(raw: &[u8], separator: &[u8]) -> Vec<u8> {
    [
        format!("Content-Length: {}", raw.len()).as_bytes(),
        separator,
        b"X-Fixture: \"",
        separator,
        separator,
        raw,
    ]
    .concat()
}

#[test]
fn skill_session_exact_history_survives_framing_depth_and_partial_progress() {
    let row = fixture();
    let initial = row["advances"][0]["stdout"].as_str().unwrap().as_bytes();
    let body = format!("{{\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{{\"fixture\":\"{}\"}}}}", "x".repeat(65536));
    for delimiter in [b"".as_slice(), b"\r\n".as_slice(), b"\n".as_slice()] {
        let first = if delimiter.is_empty() {
            initial.to_vec()
        } else {
            framed(initial, delimiter)
        };
        let progress = if delimiter.is_empty() {
            [body.as_bytes(), b"\n"].concat()
        } else {
            framed(body.as_bytes(), delimiter)
        };
        let mut state = advance(&begin(&row["skill_uri"])["state"], &first).unwrap();
        assert_eq!(state["write"], row["advances"][0]["write"]);
        assert_eq!(state["done"], false);
        let expected = state["state"]["page"].clone();
        for size in progress.len() - 41..progress.len() {
            let capture = [first.as_slice(), &progress[..size]].concat();
            state = advance(&state["state"], &capture).unwrap();
            assert_eq!(state["write"], "");
            assert_eq!(state["done"], false);
            assert_eq!(state["state"]["captured_bytes"], capture.len());
        }
        let tail = deep();
        let tail = if delimiter.is_empty() {
            ["\u{a0}".as_bytes(), tail.as_bytes()].concat()
        } else {
            framed(tail.trim_end().as_bytes(), delimiter)
        };
        let capture = [first.as_slice(), progress.as_slice(), tail.as_slice()].concat();
        state = advance(&state["state"], &capture).unwrap();
        assert_eq!(state["write"], "");
        assert_eq!(state["done"], false);
        for field in ["sent", "requests", "early", "skill"] {
            assert_eq!(state["state"]["page"][field], expected[field]);
        }
        let mut changed = capture.clone();
        let index = changed.iter().position(|&c| c == b'x').unwrap();
        changed[index] = b'y';
        assert!(advance(&state["state"], &changed).is_none());
        assert!(advance(&state["state"], &first).is_none());
    }
}

#[test]
fn early_reply_and_compacted_partial_prefix_stay_bound_without_replay() {
    let row = fixture();
    let initial = row["advances"][0]["stdout"].as_str().unwrap().as_bytes();
    let early = b"{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{}}\n";
    let mut state = advance(&begin(&row["skill_uri"])["state"], early).unwrap();
    assert_eq!(state["write"], "");
    let capture = [early.as_slice(), initial].concat();
    state = advance(&state["state"], &capture).unwrap();
    assert_eq!(state["state"]["page"]["early"], json!([2]));
    let partial = [
        capture.as_slice(),
        b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{\"fixture\":\"a",
    ]
    .concat();
    state = advance(&state["state"], &partial).unwrap();
    assert_eq!(state["write"], "");
    let changed = [&partial[..partial.len() - 1], b"b\"}}\n", deep().as_bytes()].concat();
    assert!(advance(&state["state"], &changed).is_none());
    let kept = [partial.as_slice(), b"\"}}\n", deep().as_bytes()].concat();
    let state = advance(&state["state"], &kept).unwrap();
    assert_eq!(state["state"]["page"]["early"], json!([2]));
    assert_eq!(state["write"], "");
}
