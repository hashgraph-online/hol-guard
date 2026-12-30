use super::*;

fn input(facts: Value) -> Value {
    json!({
        "schema": REQUEST_SCHEMA, "rubric_sha256": digest(RUBRIC),
        "spec_sha256": digest(SPEC), "facts": facts,
    })
}

fn first_vector() -> Value {
    let rows: Vec<Value> =
        serde_json::from_str(include_str!("../testdata/plugin_trust_rubric_1.json")).unwrap();
    rows[0].clone()
}

#[test]
fn native_rubric_matches_all_historical_adapter_outcomes() {
    let rows: Vec<Value> = [
        include_str!("../testdata/plugin_trust_rubric_1.json"),
        include_str!("../testdata/plugin_trust_rubric_2.json"),
        include_str!("../testdata/plugin_trust_rubric_3.json"),
        include_str!("../testdata/plugin_trust_rubric_4.json"),
    ]
    .into_iter()
    .flat_map(|raw| serde_json::from_str::<Vec<Value>>(raw).unwrap())
    .collect();
    assert_eq!(rows.len(), 240);
    for (index, row) in rows.into_iter().enumerate() {
        let request = serde_json::to_vec(&input(row["facts"].clone())).unwrap();
        let response = project(&request).unwrap();
        assert_eq!(
            response["request_sha256"],
            format!("{:x}", Sha256::digest(&request))
        );
        let scores = response["scores"].as_array().unwrap();
        let raw_scores = row["raw_scores"].as_array().unwrap();
        assert_eq!(scores.len(), raw_scores.len());
        for (score, raw) in scores.iter().zip(raw_scores) {
            assert_eq!(score.as_f64(), raw.as_f64(), "raw score in vector {index}");
        }
        let expected = row["expected"]["adapters"].as_array().unwrap();
        assert_eq!(scores.len(), expected.len());
        for (score, adapter) in scores.iter().zip(expected) {
            if adapter[1] == false {
                assert!(score.is_null());
            } else {
                // Python's public adapter materialization rounds half-up using
                // decimal text. The host differential test checks exact rounding.
                let raw = score.as_f64().unwrap();
                let rounded = adapter[0].as_f64().unwrap();
                assert!(
                    (raw.min(100.0) - rounded).abs() <= 0.00500000001,
                    "vector {index}"
                );
            }
        }
    }
}

#[test]
fn refuses_mismatched_rubric_and_malformed_bounded_facts() {
    let good = input(first_vector()["facts"].clone());
    assert!(project(&serde_json::to_vec(&good).unwrap()).is_ok());
    for (key, bad) in [
        ("rubric_sha256", json!("wrong")),
        ("spec_sha256", json!("wrong")),
        ("schema", json!("wrong")),
        ("extra", json!(true)),
    ] {
        let mut request = good.clone();
        request[key] = bad;
        assert!(project(&serde_json::to_vec(&request).unwrap()).is_err());
    }
    for (key, bad) in [
        ("keywords", json!(4)),
        ("checks", json!([0])),
        ("checks", json!(vec![10001; 23])),
        ("extra", json!("synthetic")),
    ] {
        let mut request = good.clone();
        request["facts"][key] = bad;
        assert!(project(&serde_json::to_vec(&request).unwrap()).is_err());
    }
}
