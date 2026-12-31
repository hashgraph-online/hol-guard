//! The review a contained launch reads as its receipt.
//!
//! The launcher asks about each step of a plan again before it runs it. A
//! step reviewed on its own is an ordinary answer there: the launcher then
//! asks about the call the step came from. Nobody is asked to approve such a
//! step, so once no saved decision answers it the review itself is the reply,
//! as it is on the daemon's route (`containment_response`). No card is filed.

use super::{
    consume, custom_grant, leaving, query, site_grant, Context, HookDirectDefer, StoreShape,
    ENVELOPE_BYTES, ESCAPE_FACTOR,
};
use crate::local_store_read::{open_read_only, STORE_FILE_NAME};
use guard_command::hook_responses::Object;
use guard_contracts::NATIVE_EXACT_ACTION_MAX_BYTES;
use serde_json::Value;
use std::path::Path;

/// Whether `context` is a launcher's question about its own step.
pub(super) fn asked(context: &Context<'_>) -> bool {
    crate::hook_payload_facts_op::receipt_only(context.payload)
}

/// The review as the launcher reads it.
pub(super) fn standing(context: &Context<'_>, result: &Object) -> Value {
    Value::Object(crate::hook_review_pause_op::containment_response(
        context.harness,
        result,
    ))
}

/// The standing review where the resident answers no saved decision itself.
///
/// On Windows the daemon alone applies saved decisions. A step that any of
/// them could answer still goes to it; a step none of them names is a plain
/// review, which needs no second route to say so.
pub(super) fn undecided(
    context: &Context<'_>,
    result: &Object,
    receipt: Option<&Value>,
    input: &query::QueryInput<'_>,
) -> Result<Value, HookDirectDefer> {
    const DEFER: HookDirectDefer = HookDirectDefer::SavedDecision;
    let selectors = site_grant::selectors(context, result);
    if !selectors.is_empty() {
        return Err(DEFER);
    }
    let (artifact_id, exact) = query::exact_action(input, result, receipt)?;
    let encoded = serde_json::to_vec(&exact).map_err(|_| DEFER)?;
    if encoded.len() * ESCAPE_FACTOR + ENVELOPE_BYTES > NATIVE_EXACT_ACTION_MAX_BYTES {
        return Err(DEFER);
    }
    let token = crate::native_exact_action_op::approval_token_for_home(
        &exact,
        Path::new(context.guard_home),
    );
    {
        let connection = open_read_only(&Path::new(context.guard_home).join(STORE_FILE_NAME))
            .ok()
            .flatten()
            .ok_or(DEFER)?;
        let _snapshot = connection.unchecked_transaction().map_err(|_| DEFER)?;
        let store = StoreShape {
            connection: &connection,
            harness: context.harness,
            artifact_id: &artifact_id,
        };
        if !store.supported()?
            || store.decided(token.as_deref().ok())?
            || (store.grants()? && custom_grant(context, result, input.environment).is_some())
            || leaving::settled(context, &connection, result).is_some()
        {
            return Err(DEFER);
        }
    }
    // An approve-once is only looked at here: a deferred answer spends nothing.
    if consume::answer(context, result, &exact, receipt, &artifact_id)?.is_some() {
        return Err(DEFER);
    }
    Ok(standing(context, result))
}

#[cfg(all(test, unix))]
#[path = "hook_direct_saved_receipt_tests.rs"]
mod tests;
