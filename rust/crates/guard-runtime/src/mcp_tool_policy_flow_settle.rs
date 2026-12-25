//! The harness hook's approval of a call, applied to the relay's review of the same call.

use guard_command::effect_decision::GuardAction;

use crate::mcp_tool_policy_decision::Current;

/// The source of a relayed call the hook allowed on the user's approval.
pub(super) const HOOK_APPROVED_SOURCE: &str = "hook-approved-call";
pub(super) const HOOK_APPROVED_SUMMARY: &str =
    "You approved this exact call on Guard's review card.";

/// Whether the hook's approval of this exact call may settle the relay's `current` review.
///
/// The hook applies the same cached site answers to the call (BP-T127): a provider review raises
/// its card to review, and the user's Allow once or saved exact allow keeps answering it, as the
/// approval invariant requires. A site-question provider review on the relay is that same review,
/// so the hook's approval settles it too. `added` holds the signals the relay's provider floor
/// added; each must be a provider review, so a fresh check that could not run or managed policy
/// that cannot be read still decides. The page-script question (BP-T086) is asked only on the
/// relay, which alone holds the page's scripts, so the hook's card never showed it: when the relay
/// holds scripts for the page, a provider review is never settled. An enforced block always decides.
pub(super) fn hook_may_settle(
    current: &Current,
    floor_kept: bool,
    added: &[String],
    page_scripts: bool,
) -> bool {
    use crate::mcp_tool_policy_provider::PROVIDER_REVIEW_SOURCE;
    let review = matches!(
        current.action,
        GuardAction::Review | GuardAction::RequireReapproval
    );
    let site_review = !page_scripts
        && current.source == PROVIDER_REVIEW_SOURCE
        && !added.is_empty()
        && added.iter().all(|signal| {
            signal
                .strip_prefix(PROVIDER_REVIEW_SOURCE)
                .is_some_and(|rest| rest.starts_with(':'))
        });
    review && (floor_kept || site_review)
}

#[cfg(test)]
#[path = "mcp_tool_policy_flow_settle_tests.rs"]
mod tests;
