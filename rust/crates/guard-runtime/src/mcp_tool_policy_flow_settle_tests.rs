//! Which relay reviews the hook's approval of the same exact call settles.

use guard_command::effect_decision::GuardAction;

use super::hook_may_settle;
use crate::mcp_tool_policy_decision::Current;
use crate::mcp_tool_policy_provider::{
    PROVIDER_BLOCK_SOURCE, PROVIDER_FRESH_CHECK_SOURCE, PROVIDER_MANAGED_UNKNOWN_SOURCE,
    PROVIDER_REVIEW_SOURCE,
};

fn current(action: GuardAction, source: &str) -> Current {
    Current {
        action,
        source: source.to_owned(),
        signals: vec!["browser-navigation".to_owned()],
        summary: "A browser call.".to_owned(),
        risk_categories: Vec::new(),
    }
}

#[test]
fn a_review_the_floor_kept_out_of_is_settled() {
    assert!(hook_may_settle(
        &current(GuardAction::Review, "mcp-tool-policy"),
        true
    ));
    assert!(hook_may_settle(
        &current(GuardAction::RequireReapproval, "mcp-tool-policy"),
        true
    ));
}

#[test]
fn a_provider_review_is_the_review_the_hook_card_settled() {
    assert!(hook_may_settle(
        &current(GuardAction::Review, PROVIDER_REVIEW_SOURCE),
        false
    ));
}

#[test]
fn a_block_or_another_floor_still_decides() {
    assert!(!hook_may_settle(
        &current(GuardAction::Block, PROVIDER_BLOCK_SOURCE),
        false
    ));
    assert!(!hook_may_settle(
        &current(GuardAction::Block, "mcp-tool-policy"),
        true
    ));
    for source in [PROVIDER_FRESH_CHECK_SOURCE, PROVIDER_MANAGED_UNKNOWN_SOURCE] {
        assert!(!hook_may_settle(
            &current(GuardAction::Review, source),
            false
        ));
    }
    assert!(!hook_may_settle(
        &current(GuardAction::Allow, PROVIDER_REVIEW_SOURCE),
        false
    ));
}
