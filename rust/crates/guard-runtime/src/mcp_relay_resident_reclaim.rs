//! Waiting out the daemon's republish: a decision that finds the lane closed for one, and a
//! claim that a republish overtook.
//!
//! Saving an approval re-signs the store, and the daemon republishes it unasked. A call decided
//! just before that lands holds a claim made under the replaced snapshot, which the resident
//! refuses without spending the approval. An agent can send its call again, but a page that moves
//! the browser by itself cannot, so the relay asks for the decision once more.

use super::authority::{reply, Reply};
use super::*;
use crate::mcp_relay_decide::CLAIM_AUTHORITY_CHANGED;
use crate::mcp_relay_lane::{within_republish, RetryWindow};

impl ResidentRelayAuthority {
    /// Send one decide request, and again while a republish or an unprepared lane defers it.
    pub(super) fn decided(&mut self, guard_home: &Path, payload: &[u8]) -> Option<Vec<u8>> {
        let mut output = self.exchange(guard_home, payload);
        // Retries share one budget: each is bounded by it, and none starts
        // without the time a resident needs to answer.
        // A defer the daemon's republish clears is waited on for longer: an
        // approval re-signs the store and the daemon republishes it unasked,
        // closing the lane meanwhile, and the call then reads it.
        let mut window = RetryWindow::starting(Instant::now());
        while output.as_deref().and_then(reply).is_none() {
            let code = output.as_deref().and_then(defer::defer_code);
            let deadline = window.deadline(code.as_deref());
            if !self.rekick(output.as_deref(), deadline) || remaining(deadline) < MINIMUM_TIMEOUT {
                break;
            }
            output = self.exchange_until(guard_home, payload, deadline);
        }
        output
    }

    /// The claim's answer, or the answer of the one repeat a republish earns it.
    pub(super) fn reclaimed(
        &mut self,
        request: &Value,
        answered: Option<Vec<u8>>,
    ) -> Option<Vec<u8>> {
        claimed_again(
            self,
            request,
            answered,
            |relay| {
                let guard_home = PathBuf::from(&relay.facts.as_ref()?.guard_home);
                relay.decided(&guard_home, &request::decide_payload(request)?)
            },
            |relay, ticket| relay.send_claim(&relay.claim_payload(ticket, None)?),
        )
    }
}

/// Decide the same call again and spend the claim that decision holds, once. A block is the
/// call's answer; any other decision settles nothing here, so the first refusal stands.
fn claimed_again<L>(
    lane: &mut L,
    request: &Value,
    answered: Option<Vec<u8>>,
    decide: impl FnOnce(&mut L) -> Option<Vec<u8>>,
    claim: impl FnOnce(&mut L, &str) -> Option<Vec<u8>>,
) -> Option<Vec<u8>> {
    if !unspent(request, answered.as_deref()) {
        return answered;
    }
    let Some(output) = decide(lane) else {
        return answered;
    };
    match reply(&output) {
        // A lost answer may have spent the approval, so it is not read as the first refusal.
        Some(Reply::Claim { ticket }) => claim(lane, &ticket),
        Some(Reply::Block { .. }) => Some(output),
        _ => answered,
    }
}

/// Whether a refused claim left its approval unspent for a reason a republish clears. A decision
/// that carried a prompt's answer is never repeated: the answer is spent by the call it was for.
/// A refused claim rolls back whole, so either code means nothing was spent. Without a reply
/// nothing says what the claim spent, so it is never repeated either.
fn unspent(request: &Value, answered: Option<&[u8]>) -> bool {
    let prompted = request
        .pointer("/inline/answer")
        .is_some_and(|answer| !answer.is_null());
    !prompted
        && answered
            .and_then(defer::defer_code)
            .is_some_and(|code| code == CLAIM_AUTHORITY_CHANGED || within_republish(&code))
}

#[cfg(test)]
#[path = "mcp_relay_resident_reclaim_tests.rs"]
mod tests;
