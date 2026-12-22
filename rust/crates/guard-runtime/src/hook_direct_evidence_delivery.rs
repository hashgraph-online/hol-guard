//! Compatibility transport for residents which predate scheduled evidence.
//! Project this once at packaging time. Polls and shutdown must never have to
//! start a second process to negotiate with an older resident.

use super::{
    HOOK_DIRECT_EVIDENCE_HEALTH_ACK_FEATURE as ACK, HOOK_DIRECT_EVIDENCE_HEALTH_FEATURE as HEALTH,
    HOOK_DIRECT_EVIDENCE_HEALTH_TRANSITION_FEATURE as TRANSITION,
    HOOK_DIRECT_EVIDENCE_OBSERVATION_FEATURE as OBSERVE, HOOK_DIRECT_EVIDENCE_POLL_FEATURE as POLL,
    HOOK_DIRECT_EVIDENCE_RECOVERY_FEATURE as RECOVER,
    HOOK_DIRECT_EVIDENCE_SCHEDULED_RECOVERY_FEATURE as SCHEDULED,
    HOOK_DIRECT_EVIDENCE_SHUTDOWN_RECOVERY_FEATURE as SHUTDOWN,
    HOOK_DIRECT_EVIDENCE_SHUTDOWN_RECOVERY_V2_FEATURE as SELECT,
};
use serde_json::{json, Value};

#[path = "hook_evidence_writer_routes.rs"]
mod routes;

/// The first receipt route is for a split writer, the second for a writer
/// that can link the receipt to the final activity. A deferred caller uses
/// the same ordering after its policy fence. Only a pre-tool answer can
/// create a new command activity at settlement.
fn worker() -> Value {
    fn route(edge: &str, receipt: [&str; 2]) -> Value {
        // After the policy fence, an uncertain direct submission must never
        // be repeated, even if settlement fails. Otherwise a final writer
        // links the receipt on success or flushes it separately on failure.
        let claimed = receipt.map(|writer| match writer {
            "final" => vec!["flush_on_failure", "activity"],
            _ if edge == "review" => vec!["receipt", "activity"],
            _ => vec!["receipt"],
        });
        json!({
            "edge": edge, "receipt": receipt, "settled_activity": edge == "review",
            "claimed": [claimed, [[], []]]
        })
    }
    json!({
        "PreToolUse": route("review", ["split", "final"]),
        "PostToolUse": route("post", ["post", "post"]),
        "UserPromptSubmit": route("prompt", ["split", "split"]),
        "*": route("return", ["split", "split"])
    })
}

/// Ordered by precedence. A consumer can own recovery while polling even
/// when the same resident needs a writer handoff during shutdown. A v2 flag
/// alone never authorizes v1 shutdown requests.
pub(crate) fn delivery_plan() -> Value {
    let writer = json!({"writer": true, "requires": [HEALTH], "send": ["handoff"]});
    let legacy = json!({"requires": [], "send": []});
    let unbound = json!([writer, legacy]);
    json!({
        "schema": "hol-guard.hook-evidence-delivery.v1",
        "worker": worker(),
        "writer": routes::project(),
        "poll": {
            "unbound": unbound,
            "consumer": [
                {"requires": [SCHEDULED], "send": ["resident"]},
                {"writer": true, "requires": [HEALTH, ACK, RECOVER], "send": ["handoff","check","native","repair"]},
                {"writer": true, "requires": [HEALTH, ACK], "send": ["handoff","check","native"]},
                writer, legacy
            ]
        },
        "shutdown": {
            "unbound": unbound,
            "consumer": [
                {"requires": [SHUTDOWN, SELECT], "send": ["resident","select"]},
                {"requires": [SHUTDOWN, ACK], "send": ["handoff","check","native","repair"]},
                {"requires": [SHUTDOWN], "send": ["handoff"]},
                {"writer": true, "requires": [HEALTH, ACK], "send": ["handoff","check"]},
                writer, legacy
            ]
        },
        "observation": [OBSERVE],
        "transition": [OBSERVE, TRANSITION],
        // Older peers return identities instead of a transition. The writer
        // may have replaced either cursor during recovery. A stale reply
        // cannot clear its replacement, even if the old ACK was confirmed.
        "legacy_clear": {
            "pending": [
                ["pending_epoch_changed"],
                ["pending_checked", "check_confirmed"],
                ["pending_sent", "ack_current", "ack_confirmed"]
            ],
            "ack": [
                ["ack_current", "ack_epoch_changed"],
                ["ack_current", "ack_confirmed"]
            ]
        },
        "poll_cursor": [OBSERVE, POLL],
        "scheduled": [super::HOOK_DIRECT_EVIDENCE_SCHEDULED_OBSERVATION_FEATURE, SCHEDULED, SELECT],
        "wait": {
            "published": super::HOOK_DIRECT_EVIDENCE_SHUTDOWN_WAIT_FEATURE,
            "candidate": super::HOOK_DIRECT_EVIDENCE_CANDIDATE_SHUTDOWN_WAIT_FEATURE,
        },
        "interval_seconds": super::consumer::POLL.as_secs_f64(),
        "max_idle_seconds": super::MAX_IDLE_POLL.as_secs_f64(),
        "idle_multiplier": super::IDLE_MULTIPLIER
    })
}
