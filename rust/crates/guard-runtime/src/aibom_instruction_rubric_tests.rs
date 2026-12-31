use super::*;
use serde_json::Value;

#[test]
fn packaged_instruction_rubric_preserves_historical_scores_and_evidence() {
    let rows: Vec<Value> = [
        include_str!("../testdata/aibom_trust_claims/instruction_domain_vectors.json"),
        include_str!("../testdata/aibom_trust_claims/instruction_word_boundary_vectors.json"),
    ]
    .into_iter()
    .flat_map(|data| serde_json::from_str::<Vec<Value>>(data).unwrap())
    .collect();
    assert_eq!(rows.len(), 23);
    for row in rows {
        let actual = analyze(
            row["text"].as_str().unwrap(),
            row["term_text"].as_str(),
            row["is_json_object"].as_bool().unwrap(),
            row["role"].as_str().unwrap(),
            row["item_kind"].as_str().unwrap(),
        );
        let expected = &row["expected"];
        if expected.is_null() {
            assert!(actual.is_none(), "{}", row["case"]);
            continue;
        }
        let actual = actual.unwrap();
        assert_eq!(
            actual.score,
            expected["score"].as_f64().unwrap(),
            "{}",
            row["case"]
        );
        for (adapter, expected) in actual
            .adapters
            .iter()
            .zip(expected["adapters"].as_array().unwrap())
        {
            assert_eq!(
                adapter.applicable,
                expected["applicable"].as_bool().unwrap()
            );
            assert_eq!(
                f64::from(adapter.score),
                expected["score"].as_f64().unwrap()
            );
            if adapter.applicable {
                let component = &expected["components"][0];
                assert_eq!(adapter.rationale, component["rationale"].as_str().unwrap());
                assert_eq!(
                    serde_json::json!(adapter.evidence),
                    component["evidence"],
                    "{}",
                    row["case"]
                );
            } else {
                assert!(adapter.evidence.is_empty());
            }
        }
    }
}
