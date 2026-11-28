//! A value producer, such as `git rev-parse` in `$(git rev-parse HEAD)`, is
//! judged as a command of its own before its substitution is projected. On a
//! busy machine that check can run out of time. It then comes back as a
//! review that says so rather than an allow, nothing is projected, and the raw
//! text's "could not be evaluated" block stands. That block tells the agent to
//! rewrite a command that only needed another moment, and the hook treats it
//! as final instead of handing it to the daemon's longer budget.
//!
//! When a producer timed out and the command, with each timed-out producer
//! standing in as allowed, earns no more than a review, the block becomes the
//! timeout review the producer earned. The hook then retries the command with
//! the longer budget, where every check runs again. A producer that is refused
//! for any other reason, or a stand-in that blocks or needs reapproval, keeps
//! the block.

use super::super::{extract_generic_signals, payload_with_command};
use super::{inert, EVALUATION_FAILED};
use guard_contracts::PreToolResultV1;
use serde_json::Value;
use std::cell::RefCell;
use std::collections::HashMap;

const TIMED_OUT: &str = "native_command_extension_evaluation_timed_out";

#[derive(Clone, Copy)]
enum Seen {
    Allowed,
    TimedOut,
    Refused,
}

/// What each value producer's own check returned while the substitutions
/// were projected, so the fallback does not run those checks again.
#[derive(Default)]
pub(super) struct Producers(RefCell<HashMap<String, Seen>>);

impl Producers {
    /// Record a producer's verdict and pass `allowed` through.
    pub(super) fn note(&self, body: &str, verdict: &PreToolResultV1, allowed: bool) -> bool {
        let seen = if allowed {
            Seen::Allowed
        } else if timed_out(verdict) {
            Seen::TimedOut
        } else {
            Seen::Refused
        };
        self.0.borrow_mut().insert(body.to_owned(), seen);
        allowed
    }

    fn any_timed_out(&self) -> bool {
        self.0
            .borrow()
            .values()
            .any(|seen| matches!(seen, Seen::TimedOut))
    }

    fn get(&self, body: &str) -> Option<Seen> {
        self.0.borrow().get(body).copied()
    }
}

fn timed_out(verdict: &PreToolResultV1) -> bool {
    verdict.minimum_action == "review" && verdict.reason_code == TIMED_OUT
}

/// Turn a "could not be evaluated" block whose only obstacle was a producer
/// that ran out of time into that timeout review.
pub(super) fn settle(
    judged: PreToolResultV1,
    payload: &Value,
    producers: &Producers,
    evaluate: impl Fn(&Value) -> PreToolResultV1,
) -> PreToolResultV1 {
    if judged.reason_code != EVALUATION_FAILED || !producers.any_timed_out() {
        return judged;
    }
    let Some(command) = extract_generic_signals(payload)
        .ok()
        .and_then(|signals| signals.command)
    else {
        return judged;
    };
    let judge = |body: &str| evaluate(&payload_with_command(payload, &command, body));
    let passes = |body: &str| match producers.get(body) {
        Some(seen) => !matches!(seen, Seen::Refused),
        None => {
            let verdict = judge(body);
            verdict.minimum_action == "allow"
                || timed_out(&verdict)
                || (matches!(body, "cat" | "printf") && inert::cat_unrefused(&verdict))
        }
    };
    let Some(standin) = inert::project(&command, passes) else {
        return judged;
    };
    let verdict = judge(&standin);
    match verdict.minimum_action.as_str() {
        "allow" | "warn" | "review" | "sandbox-required"
            if verdict.reason_code != EVALUATION_FAILED =>
        {
            timed_out_review(judged)
        }
        _ => judged,
    }
}

/// Rewrite the block as the review a timed-out producer earns, so the hook
/// retries it with the longer budget instead of treating it as final.
fn timed_out_review(mut judged: PreToolResultV1) -> PreToolResultV1 {
    judged.minimum_action = "review".into();
    judged.policy_action = "review".into();
    judged.decision = "deny".into();
    judged.explicitly_benign = false;
    judged.reason_code = TIMED_OUT.into();
    judged.reason = crate::native_command_controls::TIMED_OUT_REVIEW_REASON.into();
    judged
}

#[cfg(test)]
#[path = "chain_literals_timeout_tests.rs"]
mod tests;
