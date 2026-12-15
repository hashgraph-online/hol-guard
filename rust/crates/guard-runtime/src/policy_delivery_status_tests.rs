use super::*;

#[test]
fn a_new_rejection_never_inherits_an_old_rules_remediation() {
    let answer = dispatch(&json!({
      "local":{"rejection":"new_reason","stored_error":{"reason":"old_reason","ruleId":"fixture.rule","message":"old guidance"}},
      "delivery":{"reason":"offline"}
    })).unwrap();
    assert_eq!(answer["payload"]["rejectionReason"], "new_reason");
    assert!(answer["payload"]["rejectionRuleId"].is_null());
    assert!(answer["payload"]["rejectionMessage"].is_null());
    assert!(answer["text"]
        .as_str()
        .unwrap()
        .ends_with("Cloud delivery: unavailable (offline)"));
}

#[test]
fn report_uses_cloud_counts_and_keeps_boolean_and_negative_counts_invalid() {
    let answer = dispatch(&json!({
        "local":{"bundle":{"bundleVersion":"legacy"},"ack":{"bundleVersion":"legacy","status":"applied"}},
        "delivery":{"installation_id":"fixture-device","response":{
            "versionNumber":8,"inactiveDeviceCount":-2,"deviceCount":false,
            "stateCounts":{"applied":9,"pending":3,"rejected":1},
            "devices":[{"id":" fixture-device ","state":"applied"},{"id":"other","state":"future"}]
        }}
    })).unwrap();
    let delivery = &answer["payload"]["delivery"];
    assert_eq!(delivery["thisDevice"]["id"], "fixture-device");
    assert_eq!(delivery["devices"][1]["state"], "pending");
    assert!(delivery["deviceCount"].is_null() && delivery["inactiveDeviceCount"].is_null());
    let text = answer["text"].as_str().unwrap();
    assert!(text.contains("Live version: 8 (bundle legacy)"));
    assert!(text.contains("Cloud version 8: 9 applied, 3 pending, 1 rejected"));
    assert!(!text.contains("inactive device"));
}
