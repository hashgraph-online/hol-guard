#[test]
fn pinned_python_projection_vectors() {
    let document: serde_json::Value = serde_json::from_str(include_str!(
        "../tests/fixtures/continuation_authority_vectors.json"
    ))
    .unwrap();
    for (index, case) in document["cases"].as_array().unwrap().iter().enumerate() {
        assert_eq!(
            super::evaluate(&case["args"]).unwrap(),
            case["expected"],
            "vector {index}"
        );
    }
}
