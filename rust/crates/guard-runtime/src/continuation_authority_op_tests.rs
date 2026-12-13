#[test]
fn legacy_replay_requires_the_same_offer_binding() {
    use serde_json::json;
    let offer = json!({
        "correlation_id": "gcr_00000000-0000-4000-8000-000000000001",
        "harness": "codex", "contract_version": "guard.harness-continuation.v2",
        "capability": "session-resume", "opaque_target_id": "old-target",
        "original_hook_attached": false, "wait_deadline": null,
    });
    let deadline = json!("2026-10-29T03:15:00+02:00");
    let expected = super::frozen_offer(&offer, &deadline);
    let mut args = json!({
        "offer": offer, "frozen_deadline": deadline,
        "offer_hash": super::offer_hash(&expected, false).unwrap(),
    });
    let selected = super::legacy_frozen_offer(&args).unwrap();
    assert_eq!(selected["capability"], "suspended-response");
    assert_eq!(selected["original_hook_attached"], true);
    assert!(selected["opaque_target_id"].is_null());
    assert_eq!(selected["wait_deadline"], deadline);
    args["offer"]["correlation_id"] = json!("gcr_00000000-0000-4000-8000-000000000002");
    assert!(super::legacy_frozen_offer(&args).is_err());
}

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
