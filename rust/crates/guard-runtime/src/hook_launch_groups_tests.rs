use super::*;

#[test]
fn numeric_group_requests_never_claim_termination() {
    // These are wire values only: no processes are created, checked or
    // signalled. A marker, absent marker, or purported reused ID cannot
    // establish ownership or prove that the original descendants ended.
    let groups: Vec<LostGroup> = serde_json::from_value(json!([
        {"pid": 731, "marker": "fixture"},
        {"pid": 732, "marker": null},
        {"pid": 0, "marker": "fixture"},
        {"pid": 1, "marker": "fixture"},
        {"pid": u32::MAX, "marker": "fixture"}
    ]))
    .unwrap();
    assert!(stop_lost(&groups).is_empty());
    assert!(stop_lost(&[]).is_empty());
}

#[test]
fn malformed_group_requests_still_fail_to_decode() {
    for value in [
        json!({"pid": -1, "marker": null}),
        json!({"pid": "731", "marker": null}),
        json!({"pid": 731, "marker": 4}),
        json!({"pid": 731, "marker": null, "extra": true}),
    ] {
        assert!(serde_json::from_value::<LostGroup>(value).is_err());
    }
}
