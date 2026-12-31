//! The custom rule that answers a held review before any saved decision.

use super::{review_request, Context, ReviewVerdict, REVIEW_ACTIONS};
use guard_command::hook_responses::Object;
use serde_json::Value;
use std::collections::BTreeMap;

/// `native_local_cli_grant_response` for this review: the custom rule the
/// daemon reads before any saved decision, or `None` when none applies. The
/// daemon reads it only for a review it holds at a review action, and
/// resolves the launch against `Path.home()` and `os.environ`, which it
/// published as `environment`.
pub(super) fn custom_grant(
    context: &Context<'_>,
    result: &Object,
    environment: &BTreeMap<String, String>,
) -> Option<ReviewVerdict> {
    if !result
        .get("policy_action")
        .and_then(Value::as_str)
        .is_some_and(|action| REVIEW_ACTIONS.contains(&action))
    {
        return None;
    }
    let user_home = review_request::expanded_home(environment);
    crate::hook_direct::local_cli::review_grant(&crate::hook_direct::local_cli::RuleCheck {
        // The recorded payload keeps the execution environment the hook
        // stamped, whose `PATH` the launch resolves with.
        payload: Some(context.recorded_payload),
        harness: context.harness,
        workspace: context.workspace,
        home_dir: context.home_dir,
        guard_home: context.guard_home,
        // The daemon pauses no review in Watch, so this lane never records.
        recording_only: false,
        launch_env: user_home.as_deref().map(|user_home| {
            crate::hook_direct::local_cli::LaunchEnv {
                user_home,
                env: environment,
            }
        }),
    })
}
