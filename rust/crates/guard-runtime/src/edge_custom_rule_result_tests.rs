use super::{edge_result_check, pre_tool, refused};

#[test]
fn the_edge_stamps_custom_rule_classification_from_the_rule_object() {
    let mut edge = pre_tool();
    assert_eq!(
        edge.local_cli_rule_blocked,
        edge.local_cli_rule.as_ref().map(|rule| rule.blocked)
    );
    edge.local_cli_rule_blocked = Some(false);
    assert!(edge_result_check::check(&edge).is_err());
}

#[test]
fn a_custom_block_must_match_the_final_harness_answer() {
    let mut edge = pre_tool();
    let block = serde_json::json!({"policy_action":"block"});
    edge.local_cli_rule_blocked = Some(true);
    edge.local_cli_rule = Some(guard_contracts::GuardHookLocalCliRuleV1 {
        blocked: true,
        harness_response: block.clone(),
    });
    edge.harness_response = Some(block);
    edge_result_check::check(&edge).unwrap();
    edge.harness_response = Some(serde_json::json!({"policy_action":"allow"}));
    refused(&edge);
    edge.harness_response = None;
    refused(&edge);
}
