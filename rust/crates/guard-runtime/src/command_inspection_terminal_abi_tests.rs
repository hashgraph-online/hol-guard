use super::*;
use serde_json::json;
use sha2::{Digest, Sha256};

fn encode(value: &PyVal, out: &mut Vec<u8>) {
    match value {
        PyVal::Null => out.extend_from_slice(b"null"),
        PyVal::Bool(v) => out.extend_from_slice(if *v { b"true" } else { b"false" }),
        PyVal::Int(v) => out.extend_from_slice(v.as_bytes()),
        PyVal::Float(_) => panic!("terminal ABI refuses floats"),
        PyVal::Str(v) => guard_contracts::write_json_string_utf8(v, out),
        PyVal::List(items) => {
            out.push(b'[');
            for (i, v) in items.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                encode(v, out);
            }
            out.push(b']');
        }
        PyVal::Dict(items) => {
            out.push(b'{');
            for (i, (k, v)) in items.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                guard_contracts::write_json_string_utf8(k, out);
                out.push(b':');
                encode(v, out);
            }
            out.push(b'}');
        }
    }
}
fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
fn fixture() -> Value {
    serde_json::from_str(include_str!("command_inspection_terminal_abi_oracle.json")).unwrap()
}
#[test]
fn terminal_replies_match_actual_legacy_output_and_existing_map_semantics() {
    let fixture = fixture();
    let mut probe = serde_json::Map::new();
    probe.insert("z".to_owned(), Value::Null);
    probe.insert("a".to_owned(), Value::Null);
    let ordered = probe.keys().next().unwrap() == "z";
    let mut branches = BTreeSet::new();
    for row in fixture["cases"]
        .as_array()
        .unwrap()
        .iter()
        .chain(fixture["direct"].as_array().unwrap())
    {
        let command = row["command"].as_str().unwrap();
        if row["wire"].is_null() {
            assert_eq!(row["error"], "Command text cannot be empty");
            continue;
        }
        let raw = row["wire"].as_str().unwrap();
        let envelope: Value = serde_json::from_str(raw).unwrap();
        branches.insert(envelope["facts"]["branch"].as_str().unwrap().to_owned());
        let projected = project(raw, command).expect("valid exact selected terminal facts");
        let mut bytes = Vec::new();
        encode(&projected, &mut bytes);
        assert_eq!(
            digest(&bytes),
            row["expected_sha256"].as_str().unwrap(),
            "{}",
            row["name"]
        );
        let internal = json!({"status":200,"no_store":true,(FIELD):raw});
        // json! dynamic keys require parenthesized expressions. Keep actual
        // private field name rather than accidentally accepting a string alias.
        let internal = internal.as_object().unwrap();
        assert!(internal.contains_key(FIELD));
        let (status, body, no_store) =
            reply(&Value::Object(internal.clone()), command, true).unwrap();
        assert_eq!(status, 200);
        assert!(no_store);
        assert_eq!(body, projected.to_json().unwrap());
        assert!(body.get(FIELD).is_none());
        let serialized = serde_json::to_vec(&body).unwrap();
        let expected = if ordered {
            "expected_sha256"
        } else {
            "expected_sorted_sha256"
        };
        assert_eq!(
            digest(&serialized),
            row[expected].as_str().unwrap(),
            "{}",
            row["name"]
        );
    }
    assert_eq!(
        branches,
        BTreeSet::from(
            ["unavailable", "named_block", "hold", "no_match", "review"].map(str::to_owned)
        )
    );
}
#[test]
fn old_worker_reply_and_private_marker_omission_are_distinct() {
    let old = json!({"status":200,"no_store":true,"body":{"status":"native_unavailable","classification":{"z":1,"a":2}}});
    for offered in [false, true] {
        assert_eq!(
            reply(&old, "synthetic text", offered),
            Some((200, old["body"].clone(), true))
        );
    }
    let fixture = fixture();
    let raw = fixture["cases"][1]["wire"].as_str().unwrap();
    let marked = json!({"status":200,"no_store":true,"_inspection_terminal":raw});
    assert!(reply(&marked, "synthetic text", false).is_none());
    assert!(reply(&marked, "different synthetic text", true).is_none());
    assert!(reply(&marked, "synthetic text", true).is_some());
    let mut both = marked.clone();
    both["body"] = json!({});
    assert!(reply(&both, "synthetic text", true).is_none());
    let mut wrong = marked.clone();
    wrong["status"] = json!(400);
    assert!(reply(&wrong, "synthetic text", true).is_none());
    wrong = marked;
    wrong["no_store"] = json!(false);
    assert!(reply(&wrong, "synthetic text", true).is_none());
}
#[test]
fn malformed_terminal_facts_never_become_a_public_body() {
    let fixture = fixture();
    let row = fixture["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["name"] == "ordered-ownership-parser")
        .unwrap();
    let raw = row["wire"].as_str().unwrap();
    let original: Value = serde_json::from_str(raw).unwrap();
    assert!(project(raw, "synthetic text").is_some());
    for (key, replacement) in [
        ("branch", json!("unknown")),
        ("command", json!("wrong")),
        ("floor", json!("deny")),
        ("risk_state", json!("unknown")),
        ("signals", json!(["wrong"])),
        ("wrappers", json!(["duplicate", "duplicate"])),
        ("extensions", json!([{"extension_id":"unowned"}])),
        ("trace", json!({"count":999})),
        ("private_control_evidence", json!({})),
    ] {
        let mut bad = original.clone();
        bad["facts"][key] = replacement;
        assert!(
            project(&serde_json::to_string(&bad).unwrap(), "synthetic text").is_none(),
            "{key}"
        );
    }
    for raw in [
        r#"{"schema":"guard.command-inspection-terminal.v1","schema":"guard.command-inspection-terminal.v1","facts":{}}"#,
        r#"{"schema":"guard.command-inspection-terminal.v1","facts":{"branch":"no_match","model":"\ud800"}}"#,
        r#"{"schema":"guard.command-inspection-terminal.v1","facts":{"branch":"no_match","model":NaN}}"#,
    ] {
        assert!(project(raw, "synthetic text").is_none());
    }
    let mut cap = original.clone();
    cap["facts"]["model"]["oversized"] = json!("x".repeat(FACT_CAP));
    assert!(project(&serde_json::to_string(&cap).unwrap(), "synthetic text").is_none());
}

#[test]
fn exact_producer_frame_boundary_keeps_old_output_and_omits_next_byte() {
    let fixture = fixture();
    let row = fixture["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["name"] == "benign-no-match")
        .unwrap();
    let base = row["wire"].as_str().unwrap();
    let marker = r#""opaque":"synthetic"}"#;
    assert_eq!(base.matches(marker).count(), 1);
    let build = |n: usize| {
        base.replacen(
            marker,
            &format!(r#""opaque":"synthetic","synthetic":"{}"}}"#, "x".repeat(n)),
            1,
        )
    };
    let bound = &fixture["boundary"];
    let good = build(bound["accepted_padding"].as_u64().unwrap() as usize);
    assert_eq!(
        good.len(),
        bound["accepted_wire_bytes"].as_u64().unwrap() as usize
    );
    let value = project(&good, "synthetic text").unwrap();
    let mut bytes = Vec::new();
    encode(&value, &mut bytes);
    assert_eq!(digest(&bytes), bound["accepted_sha256"].as_str().unwrap());
    let bad = build(bound["omitted_padding"].as_u64().unwrap() as usize);
    assert!(project(&bad, "synthetic text").is_none());
}

#[test]
fn dictionary_key_and_value_depth_share_the_producer_boundary() {
    let nested = |depth: usize, mut value: PyVal| {
        for _ in 0..depth {
            value = obj([("nested", value)]);
        }
        value
    };
    // A nonempty dictionary's keys and values have the same depth in the
    // producer. A value at depth 97 therefore proves the equally deep key
    // cannot be accepted even though PyVal stores keys as scalar strings.
    assert!(admissible(&nested(95, obj([("leaf", s("value"))])), 0));
    assert!(!admissible(&nested(96, obj([("leaf", s("value"))])), 0));
    // Empty dictionaries have no keys or values to count.
    assert!(admissible(&nested(96, PyVal::Dict(Vec::new())), 0));
    assert!(!admissible(&nested(97, PyVal::Dict(Vec::new())), 0));
}
