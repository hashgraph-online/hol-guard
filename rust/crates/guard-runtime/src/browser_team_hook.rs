//! The team policy keys on the agent's hook route (BPN-T099, `browser_team_policy.rs`).
//!
//! The hook judges a call before it reaches Guard's relay, and is the only judge of a browser the
//! relay does not front. So it refuses what the keys refuse and asks where they always ask, on a
//! call another layer allowed too. A call that names no page keeps its ordinary review here: the
//! relay, which knows the page, decides whether that page's site is blocked.

use std::path::Path;

use guard_command::browser_batch::UNREAD_BATCH;
use guard_command::browser_hook_mcp::hook_browser_mcp_call;
use guard_contracts::{GuardHookEnvelopeV2, PreToolResultV1};
use serde_json::{Map, Value};

use crate::browser_team_policy::{always_asks, blocks_site, quiet, refusal, types_password};
use crate::browser_team_policy::{Launch, ALWAYS_ASK};
use crate::guard_config_load::{browser_team_policy, BrowserTeamPolicy};
use crate::hook_direct::saved_decision::review_request::browser::{browser_intent, HookLaunch};
use crate::hook_direct::saved_decision::site_grant;
use crate::policy_enforcement::{hook_launch_pinned, hook_launch_relayed, ActionFloor};

/// The reason code of a browser call's ordinary review, so the card shows the call's own facts.
const BROWSER_REVIEW: &str = "native_mcp_tool_review";

/// The reason code of a batch refused because Guard could not read every step.
pub(crate) const UNREAD_BATCH_CODE: &str = "browser_batch_unread";

/// Refuses or asks about the browser call in `envelope`, as the team policy says. Every step of a
/// batched call is held to the policy as a call of its own (SBP-T010), and a batch with a step nobody can read is
/// refused: that step could open a blocked site.
pub(crate) fn apply_to_envelope(
    envelope: &GuardHookEnvelopeV2,
    harness: &str,
    result: PreToolResultV1,
) -> PreToolResultV1 {
    let result = apply_to_call(envelope, harness, result);
    let Some(call) = hook_browser_mcp_call(harness, &envelope.raw_payload) else {
        return result;
    };
    if call.batch_unread()
        && result.action.event != "UserPromptSubmit"
        && result.minimum_action != "block"
    {
        return steered(result, "block", UNREAD_BATCH_CODE, UNREAD_BATCH);
    }
    let server = call.artifact.metadata.get("server_name");
    let server = server.and_then(Value::as_str).unwrap_or_default();
    call.batch_parts().into_iter().fold(result, |result, part| {
        let mut alone = envelope.clone();
        if let Some(payload) = alone.raw_payload.as_object_mut() {
            for key in [
                "toolName",
                "toolInput",
                "mcpServer",
                "mcpTool",
                "mcp_server",
                "mcp_tool",
            ] {
                payload.remove(key);
            }
            let name = format!("mcp__{server}__{}", part.tool);
            payload.insert("tool_name".to_owned(), Value::String(name));
            payload.insert("tool_input".to_owned(), Value::Object(part.arguments));
        }
        apply_to_call(&alone, harness, result)
    })
}

fn apply_to_call(
    envelope: &GuardHookEnvelopeV2,
    harness: &str,
    result: PreToolResultV1,
) -> PreToolResultV1 {
    let Some(payload) = envelope.raw_payload.as_object() else {
        return result;
    };
    if result.action.event == "UserPromptSubmit" || result.minimum_action == "block" {
        return result;
    }
    let Some(call) = hook_browser_mcp_call(harness, &envelope.raw_payload) else {
        return result;
    };
    let policy = browser_team_policy(Path::new(&envelope.source.guard_home));
    if policy == BrowserTeamPolicy::default() {
        return result;
    }
    let source = &envelope.source;
    let intent = browser_intent(
        harness,
        payload,
        &source.guard_home,
        HookLaunch {
            workspace: source.cwd.as_deref(),
            home_dir: Some(&source.home_dir),
        },
    );
    let Some(Value::Object(fields)) = intent else {
        return result;
    };
    let typed = call
        .arguments
        .as_object()
        .is_some_and(|arguments| types_password(&fields, arguments));
    let launch = || {
        let event = result.action.event.as_str();
        let (cwd, home) = (source.cwd.as_deref(), Some(source.home_dir.as_str()));
        Launch {
            relayed: hook_launch_relayed(
                &envelope.raw_payload,
                harness,
                event,
                cwd,
                home,
                Path::new(&source.guard_home),
            ),
            pinned: hook_launch_pinned(&envelope.raw_payload, harness, event, cwd, home),
        }
    };
    if let Some((reason_code, reason)) = refusal(&policy, &fields, typed, launch) {
        return steered(result, "block", reason_code, reason);
    }
    let weaker = ActionFloor::parse(&result.minimum_action)
        .is_some_and(|floor| floor <= ActionFloor::Review);
    // The relay raises a saved secret's own ask, on the page it reads right before the value goes in,
    // and answers a call to the person itself.
    let home = std::path::Path::new(&source.guard_home);
    let relay_asks =
        || site_grant::relay::relay_answers(harness, payload, home) && launch().relayed;
    if weaker && always_asks(&policy, &fields) && !relay_asks() {
        return steered(result, "require-reapproval", BROWSER_REVIEW, ALWAYS_ASK);
    }
    result
}

fn steered(
    mut result: PreToolResultV1,
    action: &str,
    reason_code: &str,
    reason: &str,
) -> PreToolResultV1 {
    result.decision = "deny".into();
    result.minimum_action = action.into();
    result.policy_action = action.into();
    result.reason_code = reason_code.into();
    result.reason = reason.into();
    result.explicitly_benign = false;
    result
}

/// Whether the settings block the site the filed `intent` names.
pub(crate) fn site_blocked(guard_home: &str, intent: &Map<String, Value>) -> bool {
    blocks_site(&browser_team_policy(Path::new(guard_home)), intent)
}

/// Whether a listed site answers the ordinary review of the call the filed `intent` describes.
pub(crate) fn listed(guard_home: &str, intent: &Map<String, Value>, risks: &[String]) -> bool {
    quiet(&browser_team_policy(Path::new(guard_home)), intent, risks)
}

#[cfg(test)]
#[path = "browser_team_hook_tests.rs"]
mod tests;
