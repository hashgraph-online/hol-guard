use super::*;

fn input(facts: Value) -> Value {
    json!({
        "schema": REQUEST_SCHEMA,
        "rubric_sha256": digest(RUBRIC.as_bytes()),
        "spec_sha256": digest(SPEC.as_bytes()),
        "facts": facts,
    })
}

fn vectors() -> Vec<Value> {
    [
        include_str!("../testdata/skill_trust_rubric_1.json"),
        include_str!("../testdata/skill_trust_rubric_2.json"),
        include_str!("../testdata/skill_trust_rubric_3.json"),
        include_str!("../testdata/skill_trust_rubric_4.json"),
    ]
    .into_iter()
    .flat_map(|raw| serde_json::from_str::<Vec<Value>>(raw).unwrap())
    .collect()
}

#[test]
fn historical_skill_adapter_scores_are_exact() {
    let rows = vectors();
    assert_eq!(rows.len(), 240);
    for (index, row) in rows.iter().enumerate() {
        let bytes = serde_json::to_vec(&input(row["facts"].clone())).unwrap();
        let answer = project(&bytes).unwrap();
        assert_eq!(answer["scores"], row["scores"], "vector {index}");
        assert_eq!(answer["request_sha256"], digest(&bytes));
    }
}

#[test]
fn refuses_malformed_and_unbound_facts() {
    let good = input(vectors()[0]["facts"].clone());
    let bytes = serde_json::to_vec(&good).unwrap();
    assert!(project(&bytes).is_ok());
    for (field, bad) in [
        ("description_length", json!(161)),
        ("description_length", json!(-1)),
        ("tags", json!(4)),
        ("upvotes", json!(108)),
        ("upvotes", json!(true)),
        ("cisco_counts", json!([5, 0, 0, 0])),
        ("cisco_counts", json!([0, 10, 0, 0])),
        ("cisco_counts", json!([0, 0, 26, 0])),
        ("cisco_counts", json!([0, 0, 0, 101])),
    ] {
        let mut request = good.clone();
        request["facts"][field] = bad;
        assert!(
            project(&serde_json::to_vec(&request).unwrap()).is_err(),
            "{field}"
        );
    }
    let mut request = good.clone();
    request["facts"]["cisco_enabled"] = json!(false);
    request["facts"]["cisco_counts"] = json!([1, 0, 0, 0]);
    assert!(project(&serde_json::to_vec(&request).unwrap()).is_err());
    let mut request = good.clone();
    request["facts"]["private_text"] = json!("synthetic text");
    assert!(project(&serde_json::to_vec(&request).unwrap()).is_err());
    let mut request = good.clone();
    request["rubric_sha256"] = json!("wrong");
    assert!(project(&serde_json::to_vec(&request).unwrap()).is_err());
    let mut request = good;
    request["facts"].as_object_mut().unwrap().remove("upvotes");
    assert!(project(&serde_json::to_vec(&request).unwrap()).is_err());
}
