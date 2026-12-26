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

fn signal(source: &str) -> String {
    format!("{source}:provider-a")
}

#[test]
fn a_review_the_floor_kept_out_of_is_settled() {
    for action in [GuardAction::Review, GuardAction::RequireReapproval] {
        assert!(hook_may_settle(
            &current(action, "mcp-tool-policy"),
            true,
            &[],
            false
        ));
    }
}

#[test]
fn a_site_provider_review_is_the_review_the_hook_card_settled() {
    let review = current(GuardAction::Review, PROVIDER_REVIEW_SOURCE);
    assert!(hook_may_settle(
        &review,
        false,
        &[signal(PROVIDER_REVIEW_SOURCE)],
        false
    ));
}

#[test]
fn a_provider_review_beside_another_floor_signal_still_decides() {
    let review = current(GuardAction::Review, PROVIDER_REVIEW_SOURCE);
    for other in [PROVIDER_FRESH_CHECK_SOURCE, PROVIDER_MANAGED_UNKNOWN_SOURCE] {
        let added = [signal(PROVIDER_REVIEW_SOURCE), signal(other)];
        assert!(!hook_may_settle(&review, false, &added, false));
    }
    assert!(!hook_may_settle(&review, false, &[], false));
    assert!(!hook_may_settle(
        &review,
        false,
        &["provider-integration-reviewer:provider-a".to_owned()],
        false
    ));
}

#[test]
fn a_provider_review_on_a_page_with_scripts_still_decides() {
    // The script question is asked only on the relay, so the hook's card never showed it.
    let review = current(GuardAction::Review, PROVIDER_REVIEW_SOURCE);
    assert!(!hook_may_settle(
        &review,
        false,
        &[signal(PROVIDER_REVIEW_SOURCE)],
        true
    ));
}

#[test]
fn a_block_or_another_floor_still_decides() {
    assert!(!hook_may_settle(
        &current(GuardAction::Block, PROVIDER_BLOCK_SOURCE),
        false,
        &[signal(PROVIDER_BLOCK_SOURCE)],
        false
    ));
    assert!(!hook_may_settle(
        &current(GuardAction::Block, "mcp-tool-policy"),
        true,
        &[],
        false
    ));
    for source in [PROVIDER_FRESH_CHECK_SOURCE, PROVIDER_MANAGED_UNKNOWN_SOURCE] {
        assert!(!hook_may_settle(
            &current(GuardAction::Review, source),
            false,
            &[signal(source)],
            false
        ));
    }
    assert!(!hook_may_settle(
        &current(GuardAction::Allow, PROVIDER_REVIEW_SOURCE),
        false,
        &[signal(PROVIDER_REVIEW_SOURCE)],
        false
    ));
}

#[test]
fn an_approval_on_the_hook_card_settles_text_leaving_on_the_relay_too() {
    let leaving = crate::browser_leak::REASON_CODE;
    let review = current(GuardAction::Review, leaving);
    assert!(hook_may_settle(&review, true, &[], false));
    let block = current(GuardAction::Block, leaving);
    assert!(!hook_may_settle(&block, true, &[], false));
}
