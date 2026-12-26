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
//! timeout review the producer earned. A producer inside a loop is found by
//! unrolling the loop, as the projection does. The hook then retries the
//! command with the longer budget, where every check runs again. A producer
//! that is refused for any other reason, or a stand-in that blocks, requires
//! containment, or needs reapproval, keeps the block.
//!
//! A Git read whose configuration probe ran out of time is held under the Git
//! context reasons, which the hook also reviews again with the longer budget.
//! The raw text of `ref=HEAD; git diff $ref` only earns the general review,
//! which is final. When that review stands because the written-out command, or
//! a producer in it, met such a hold, it takes the hold's reason and keeps its
//! own action, so the hook looks once more before it asks.

use super::super::{extract_generic_signals, payload_with_command};
use super::{inert, unrolled, EVALUATION_FAILED};
use crate::pretool::PathContext;
use guard_contracts::PreToolResultV1;
use serde_json::Value;
use std::cell::RefCell;
use std::collections::HashMap;

const TIMED_OUT: &str = "native_command_extension_evaluation_timed_out";
const GENERAL_REVIEW: &str = "native_command_review_required";

#[derive(Clone, Copy)]
enum Seen {
    Allowed,
    TimedOut,
    Refused,
}

/// What each value producer's own check returned while the substitutions
/// were projected, so the fallback does not run those checks again.
#[derive(Default)]
pub(super) struct Producers {
    seen: RefCell<HashMap<String, Seen>>,
    held: RefCell<Option<PreToolResultV1>>,
}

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
        if !allowed && budget_hold(verdict) {
            self.held
                .borrow_mut()
                .get_or_insert_with(|| verdict.clone());
        }
        self.seen.borrow_mut().insert(body.to_owned(), seen);
        allowed
    }

    fn any_timed_out(&self) -> bool {
        self.seen
            .borrow()
            .values()
            .any(|seen| matches!(seen, Seen::TimedOut))
    }

    fn get(&self, body: &str) -> Option<Seen> {
        self.seen.borrow().get(body).copied()
    }
}

fn timed_out(verdict: &PreToolResultV1) -> bool {
    verdict.minimum_action == "review" && verdict.reason_code == TIMED_OUT
}

/// Whether `verdict` is a hold the hook reviews again with the longer budget.
fn budget_hold(verdict: &PreToolResultV1) -> bool {
    match verdict.reason_code.as_str() {
        "native_git_execution_context_review" | "native_git_helper_context_review" => {
            matches!(
                verdict.minimum_action.as_str(),
                "review" | "require-reapproval"
            )
        }
        _ => timed_out(verdict),
    }
}

/// `raw`, a general review, under the reason of the hold that kept the command
/// from being settled. Only the reason changes: the action stays `raw`'s, and
/// a review that names a cause of its own is left as it is.
pub(super) fn name_budget_hold(
    mut raw: PreToolResultV1,
    hold: &PreToolResultV1,
) -> PreToolResultV1 {
    if raw.minimum_action == "review" && raw.reason_code == GENERAL_REVIEW && budget_hold(hold) {
        raw.reason_code = hold.reason_code.clone();
        raw.reason = hold.reason.clone();
    }
    raw
}

/// Turn a "could not be evaluated" block whose only obstacle was a producer
/// that ran out of time into that timeout review.
pub(super) fn settle(
    judged: PreToolResultV1,
    payload: &Value,
    context: PathContext<'_>,
    producers: &Producers,
    evaluate: impl Fn(&Value) -> PreToolResultV1,
) -> PreToolResultV1 {
    let judged = match producers.held.borrow().as_ref() {
        Some(hold) => name_budget_hold(judged, hold),
        None => judged,
    };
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
    let Some(standin) =
        inert::project(&command, passes).or_else(|| unrolled::project(&command, context, passes))
    else {
        return judged;
    };
    let verdict = judge(&standin);
    match verdict.minimum_action.as_str() {
        "allow" | "warn" | "review" if verdict.reason_code != EVALUATION_FAILED => {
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
