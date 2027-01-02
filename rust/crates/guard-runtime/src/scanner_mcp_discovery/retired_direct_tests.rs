//! Actual historical Python assertions transferred to the native owner.
use super::*;
use std::collections::BTreeMap;
fn value(raw: &Value) -> Value {
    frames::parse_json_value(raw.as_str().expect("recorded exact JSON"))
        .expect("valid recorded JSON")
}
fn oracle() -> Value {
    test_oracle(include_bytes!(
        "../../hol-mcp-retired-direct-oracle.json.gz"
    ))
}
#[test]
fn retired_direct_frame_cases() {
    let oracle = oracle();
    for row in oracle["frames"].as_array().unwrap() {
        let raw = hex::decode(row["hex"].as_str().unwrap()).unwrap();
        let actual = parse_frames(
            &raw,
            row["session"].as_bool().unwrap(),
            row["march"].as_bool().unwrap(),
        );
        if row["error"].is_null() {
            let expected = value(&row["expected"]);
            assert_eq!(
                contracts::contract_bytes(&Value::Array(actual.unwrap())),
                contracts::contract_bytes(&expected),
                "{row}"
            );
        } else {
            assert_eq!(
                frames::diagnostic_for_test(
                    &raw,
                    row["session"].as_bool().unwrap(),
                    row["march"].as_bool().unwrap()
                ),
                row["message"].as_str(),
                "{row}"
            );
            assert_eq!(
                actual.unwrap_err(),
                if row["error"] == "_DiscoveryValueError" {
                    ParseFailure::Contract
                } else {
                    ParseFailure::Syntax
                },
                "{row}"
            );
        }
    }
}
#[test]
fn retired_direct_validation_and_inventory_cases() {
    let oracle = oracle();
    for kind in ["list", "metadata", "cache", "task", "inventory"] {
        for row in oracle[kind].as_array().unwrap() {
            let expected = value(&row["expected"]);
            let raw = row["args"].as_str().expect("recorded exact JSON");
            let Some(args) = frames::parse_json_value(raw) else {
                // The Python direct validator was also called with nonfinite
                // floats. They are rejected at the native JSON boundary before
                // a task object can be constructed.
                assert_eq!(kind, "task", "{row}");
                assert_eq!(expected, Value::Bool(false), "{row}");
                assert!(raw.contains(":Infinity"), "{row}");
                continue;
            };
            let actual = match kind {
                "list" => pages::list_result(
                    &args[0],
                    args[1].as_str().unwrap(),
                    args[2].as_str().unwrap(),
                )
                .cloned()
                .unwrap_or(Value::Null),
                "metadata" => serde_json::json!(list_metadata(
                    args[0].as_str().unwrap(),
                    args[1].as_array().unwrap()
                )),
                "cache" => serde_json::json!(list_cache(&args[0])),
                "task" => serde_json::json!(valid_task(&args[0])),
                "inventory" => {
                    let tools: Vec<_> = args[1]
                        .as_array()
                        .unwrap()
                        .iter()
                        .flat_map(|id| {
                            args[0][id.to_string()]["result"]["tools"]
                                .as_array()
                                .unwrap()
                                .iter()
                                .cloned()
                        })
                        .collect();
                    serde_json::json!(tool_inventory(&tools).unwrap())
                }
                _ => unreachable!(),
            };
            assert_eq!(
                contracts::contract_bytes(&actual),
                contracts::contract_bytes(&expected),
                "{kind} {row}"
            );
        }
    }
}
#[test]
fn retired_direct_page_sequences() {
    let oracle = oracle();
    let mut sessions = BTreeMap::new();
    for row in oracle["pages"].as_array().unwrap() {
        let id = row["id"].as_u64().unwrap();
        let p = sessions.entry(id).or_insert_with(|| {
            DiscoveryPages::with_skill(
                row["before"].as_str().unwrap(),
                "3.63.0",
                row["skill"].as_str().map(str::to_owned),
            )
        });
        let capture = hex::decode(row["hex"].as_str().unwrap()).unwrap();
        let (write, done) = p.advance(&capture);
        assert_eq!(
            write.as_bytes(),
            hex::decode(row["write"].as_str().unwrap()).unwrap(),
            "{row}"
        );
        assert_eq!(done, row["done"], "{row}");
        assert_eq!(p.protocol(), row["after"], "{row}");
        assert_eq!(p.export_state()["sent"], row["sent"], "{row}");
        assert_eq!(serde_json::json!(p.request_ids()), row["requests"], "{row}");
    }
}
