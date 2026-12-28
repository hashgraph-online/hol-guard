//! The `safe-alternative` block a silent review answers with, once the
//! request is queued with its `approval.created` event. Part of the
//! resident's review queue (`hook_direct_review_queue.rs`).

use super::super::{Context, HookDirectDefer, ENVELOPE_BYTES, ESCAPE_FACTOR};
use super::{
    connector, falsy_or_text, live_wait_facts, queued_request, run_lookup, write, Flags,
    SILENT_WRITE_METHOD,
};
use crate::blocked_request_mode::{
    safe_alternative_block, safe_alternative_reason_with_retry, BLOCKED_REASON,
};
use crate::guard_store_approval_request::rewrite_approval_url;
use crate::native_review_link::{canonical_harness, now_micros};
use guard_command::hook_responses::Object;
use guard_contracts::HOOK_RENDER_MAX_BYTES;
use serde_json::{json, Map, Value};
use std::path::Path;

/// The silent block for a request queued with its `approval.created` event,
/// and the connector-setup notice the evidence drain raises for it, if any.
pub(super) fn silent(
    context: &Context<'_>,
    result: &Object,
    oauth_source: &str,
    request: Value,
    flags: Flags,
    lookup: Option<connector::Lookup>,
) -> Result<(Value, Option<Value>), HookDirectDefer> {
    let Flags {
        ask,
        retry_reuses_approval,
        exact_action_allowable,
    } = flags;
    let reason = falsy_or_text(result.get("reason"), BLOCKED_REASON)?;
    let reason_code = falsy_or_text(result.get("reason_code"), "unknown")?;
    // A quiet hold already names the safe other way, so the agent goes on with that: no link to
    // send the person to, and no approval to wait for.
    let held = crate::browser_leak::is_quiet_hold(result);
    let safe_reason = if held {
        reason.to_owned()
    } else {
        safe_alternative_reason_with_retry(
            reason,
            Some(reason_code),
            Some(true),
            retry_reuses_approval,
            exact_action_allowable,
        )
    };
    // The unlinked block renders before the write, so a block the resident
    // cannot render leaves the queue to the daemon. A review the lookup may
    // give a connector also renders with the longest setup reason it could get.
    let unlinked =
        silent_block(context.harness, result, &safe_reason).ok_or(HookDirectDefer::ReviewQueue)?;
    if lookup.is_some() {
        if let Some(longest) =
            connector::longest_reason(ask, retry_reuses_approval, exact_action_allowable)
        {
            silent_block(context.harness, result, &longest).ok_or(HookDirectDefer::ReviewQueue)?;
        }
    }
    let setup = run_lookup(context, lookup)?;
    let setup_reason = setup
        .as_ref()
        .and_then(|setup| setup.reason(ask, retry_reuses_approval, exact_action_allowable));
    let unlinked = match &setup_reason {
        Some(text) => {
            silent_block(context.harness, result, text).ok_or(HookDirectDefer::ReviewQueue)?
        }
        None => unlinked,
    };
    let mut reason = setup_reason.unwrap_or(safe_reason);
    let links = !held
        && connector::links(
            setup.as_ref(),
            ask,
            retry_reuses_approval,
            exact_action_allowable,
        );
    use crate::blocked_request_mode::NextStep;
    let step = if retry_reuses_approval && links {
        crate::blocked_request_mode::suggest_next_step(
            context.harness,
            ask,
            setup.is_some(),
            reason_code,
            context.guard_home,
            context.home_dir,
            &mut reason,
        )
    } else {
        NextStep::Wait
    };
    let redirected = step != NextStep::Wait;
    // Approving a row that is neither bound to the retry nor eligible for an
    // exact-action Always cannot let the agent run the action, so the reason
    // does not send the user to approve it; nor does an MCP setup reason in
    // the default mode.
    let approval_url = request
        .get("approval_url")
        .and_then(Value::as_str)
        .filter(|_| links)
        .map(str::to_owned);
    let request = queued_request(context, result, request, setup.as_ref());
    // A block that links its approval holds the Codex bridge's wait, so the
    // write links that wait too: approving the row then releases the waiting
    // call instead of leaving it to time out into a manual retry.
    let mut extra = Map::new();
    if approval_url.is_some() {
        if let Some(facts) = live_wait_facts(context) {
            extra.insert(crate::codex_live_wait_build::FACTS_KEY.to_owned(), facts);
        }
    }
    let stored_id = write(context, SILENT_WRITE_METHOD, oauth_source, request, extra)?;
    let notice = setup
        .as_ref()
        .map(|setup| setup.stored(context, oauth_source, &stored_id));
    let hint = if retry_reuses_approval && !redirected && !held {
        crate::blocked_request_mode::approval_wait_hint_for_home(
            &stored_id,
            context.guard_home,
            context.home_dir,
        )
    } else {
        String::new()
    };
    let reason = if hint.is_empty() {
        reason
    } else {
        format!("{reason} {hint}")
    };
    // Diagnostics must not crowd the notification out of a hook protocol
    // that drops extra fields. A compact block preserves the wait command.
    let unlinked = silent_block(context.harness, result, &reason)
        .or_else(|| {
            silent_block(
                context.harness,
                &Map::new(),
                &format!("HOL Guard paused this action. {hint}"),
            )
        })
        .unwrap_or(unlinked);
    // The request is queued now, so a link that cannot be added keeps the
    // unlinked block rather than handing the hook back.
    let linked = approval_url.and_then(|url| {
        let url = rewrite_approval_url(&url, &stored_id);
        let reason = crate::native_review_link::agent_review_reason(
            &canonical_harness(context.harness),
            &reason,
            &url,
            Path::new(context.guard_home),
            now_micros()?,
        )?;
        let reason = crate::desktop_review_link::with_desktop_link(
            reason,
            Path::new(context.guard_home),
            &url,
        );
        let reason = crate::native_review_link::redirect_relay(reason, redirected);
        silent_block(context.harness, result, &reason)
    });
    let mut blocked = linked.unwrap_or(unlinked);
    // Extensions can watch the handle; other harnesses see the read-only wait
    // command in their reason. Only a bound retry gets this notification.
    if retry_reuses_approval && !held && step != NextStep::Replacement {
        blocked.insert(
            "approval_resume".to_owned(),
            json!({"request_id": stored_id, "poll_path": format!("/v1/requests/{stored_id}")}),
        );
    }
    Ok((Value::Object(blocked), notice))
}

/// The `safe-alternative` block for `reason`, or `None` when the daemon's
/// render request could exceed its size limit.
pub(super) fn silent_block(harness: &str, result: &Object, reason: &str) -> Option<Object> {
    let mut blocked = result.clone();
    blocked.insert("decision".to_owned(), json!("deny"));
    blocked.insert("minimum_action".to_owned(), json!("block"));
    blocked.insert("policy_action".to_owned(), json!("block"));
    blocked.insert("reason".to_owned(), json!(reason));
    let encoded = serde_json::to_vec(&blocked).ok()?.len() + harness.len();
    if encoded * ESCAPE_FACTOR + ENVELOPE_BYTES > HOOK_RENDER_MAX_BYTES {
        return None;
    }
    Some(safe_alternative_block(harness, result, reason))
}
