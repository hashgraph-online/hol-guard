//! Compile the approval handoff before a hook samples its fence and deadline.
//! Never wait on a second process between observing a binding and using it.

use serde_json::{json, Value};

fn before_review(claim: bool, claimed: bool, bound: bool) -> &'static str {
    match (claim, claimed, bound) {
        (true, true, true) => "settle_after_check",
        (true, false, true) => "settle_in_review",
        _ => "inspect",
    }
}

fn pause(claim: bool, claimed: bool, expired: bool) -> Value {
    // A claimed retry must carry even an expired spend deadline. Only the
    // owner can tell whether an earlier attempt already consumed the grant.
    let preview = match (claim, claimed, expired) {
        (_, true, _) => "claimed",
        (_, false, true) => "expired",
        (true, false, false) => "terminal",
        (false, false, false) => "inspect",
    };
    let peek = expired && claim && !claimed;
    let spend = claim && !peek;
    let late = match preview {
        "expired" => vec!["saved_decision", "custom_response", "pending"],
        "claimed" => vec!["pending"],
        _ => vec!["pending", "allowed", "blocked"],
    };
    json!({"preview": preview, "peek": peek, "spend": spend, "late": late})
}

pub(super) fn project() -> Value {
    let mut review = Vec::new();
    let mut selection = Vec::new();
    for claim in [false, true] {
        for claimed in [false, true] {
            for bound in [false, true] {
                review.push(json!([
                    [claim, claimed, bound],
                    before_review(claim, claimed, bound)
                ]));
            }
            for expired in [false, true] {
                selection.push(json!([
                    [claim, claimed, expired],
                    pause(claim, claimed, expired)
                ]));
            }
        }
    }
    json!({
        "review": review,
        "selection": selection,
        "settlement": {"allowed": "deliver", "unchanged": "deliver", "pending": "kept_for_retry"},
        "pending_retry_ms": 200,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn claimed_grants_wait_for_the_final_binding_check() {
        for claimed in [false, true] {
            for bound in [false, true] {
                assert_eq!(before_review(false, claimed, bound), "inspect");
                assert_eq!(before_review(true, claimed, false), "inspect");
            }
        }
        assert_eq!(before_review(true, true, true), "settle_after_check");
        assert_eq!(before_review(true, false, true), "settle_in_review");
    }

    #[test]
    fn late_retries_cannot_turn_into_new_approvals() {
        for claim in [false, true] {
            let retry = pause(claim, false, true);
            assert_eq!(retry["spend"], false);
            assert_eq!(retry["peek"], claim);
            assert_eq!(retry["preview"], "expired");
            let claimed = pause(claim, true, true);
            assert_eq!(claimed["late"], json!(["pending"]));
            assert_eq!(claimed["spend"], claim);
            assert_eq!(claimed["preview"], "claimed");
        }
        assert_eq!(pause(false, false, false)["spend"], false);
        assert_eq!(pause(true, false, false)["preview"], "terminal");
    }
}
