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
pub(crate) use routes::worker_post;

/// Select the lease family before filtering unsupported fields. A Unix
/// publication must never become a Windows nonce on resident downgrade.
fn publication() -> Value {
    use super::{
        HOOK_DIRECT_EVIDENCE_CONSUMER_FEATURE as CONSUMER,
        WINDOWS_EVIDENCE_CONSUMER_FEATURE as WINDOWS,
    };
    use crate::hook_direct_evidence::{UNIX_LEASE, WINDOWS_LEASE};
    let batch = crate::hook_direct_evidence::HOOK_DIRECT_EVIDENCE_BATCH_FEATURE;
    json!({
        "batch": batch,
        "consumer": CONSUMER,
        "health": HEALTH,
        "windows": WINDOWS,
        "windows_pipe": crate::windows_hook_readiness_lease::transport(),
        "retirement": crate::windows_private_state::resident::retirement_transport(),
        "leases": {"workspace_readiness_lease": UNIX_LEASE, "windows_workspace_readiness_lease": WINDOWS_LEASE},
        "recovery": [SCHEDULED, SHUTDOWN],
        "issue": [
            {"requires": [batch, CONSUMER, HEALTH, UNIX_LEASE], "source": "lease"},
            {"requires": [batch, CONSUMER, HEALTH, WINDOWS], "source": "nonce"}
        ],
        "relay": [
            {"requires": [CONSUMER, WINDOWS], "receipt": "nonce"},
            {"requires": [CONSUMER, UNIX_LEASE], "receipt": "lease"}
        ],
        "ack": ACK, "select": SELECT,
        "scheduled": super::HOOK_DIRECT_EVIDENCE_SCHEDULED_OBSERVATION_FEATURE,
        "wait": super::HOOK_DIRECT_EVIDENCE_SHUTDOWN_WAIT_FEATURE,
        "candidate_wait": super::HOOK_DIRECT_EVIDENCE_CANDIDATE_SHUTDOWN_WAIT_FEATURE
    })
}

/// Project the three phases of a worker call. Each request is indexed by
/// uncertainty, deferral and receipt capability. Immediate delivery uses the
/// same first two stamps and the final writer capability. After the fence
/// only uncertainty and the final writer matter.
pub(crate) fn worker() -> Value {
    fn route(edge: &str) -> Value {
        let review = edge == "review";
        // A prompt notice is safe to expose only with its decision receipt.
        // Deferring the write does not change this requirement.
        let completion = [false, true].map(|receipt| match (edge, receipt) {
            ("prompt", false) => "invalid",
            ("prompt", true) => "return",
            _ => edge,
        });
        let request = [false, true].map(|uncertain| {
            [false, true].map(|deferred| {
                [false, true].map(|writer| {
                    let record = !uncertain && !deferred;
                    json!({
                        "record_receipt": record && writer,
                        "record_activity": record,
                        "record_pre_tool_activity": record && review,
                    })
                })
            })
        });
        let claimed = [false, true].map(|uncertain| {
            [false, true].map(|combined| match (uncertain, review, combined) {
                (true, _, _) => vec![],
                (_, true, true) => vec!["flush_on_failure", "activity"],
                (_, true, false) => vec!["receipt", "activity"],
                _ => vec!["receipt"],
            })
        });
        let immediate = [false, true].map(|uncertain| {
            [false, true].map(|deferred| {
                [false, true].map(|combined| match (edge, uncertain, deferred) {
                    // Discovery and activity belong to the post-tool answer.
                    // Only its receipt may be held for the fence.
                    ("post", false, true) => vec!["post", "hold_receipt"],
                    ("post", false, false) => vec!["post"],
                    (_, true, _) => vec![],
                    ("review", _, true) => vec!["stage_activity"],
                    (_, _, true) => vec![],
                    _ => claimed[0][usize::from(combined)].clone(),
                })
            })
        });
        json!({
            "dispatch": ([false, true].map(|uncertain| [false, true].map(|claim| {
                if claim && !uncertain {
                    vec!["direct", "edge"]
                } else {
                    vec!["edge"]
                }
            }))),
            "edge": edge, "completion": completion,
            "request": request, "immediate": immediate, "claimed": claimed,
        })
    }
    json!({
        "PreToolUse": route("review"),
        "PostToolUse": route("post"),
        "UserPromptSubmit": route("prompt"),
        "*": route("return")
    })
}

/// A candidate may resolve to the previous consumer or to a legacy page.
/// A confirmed consumer cannot be replaced with a page-level shutdown stamp.
fn retirement() -> Value {
    let source = [false, true].map(|attempted| {
        [false, true].map(|published| {
            [false, true].map(|reported| match (attempted, published, reported) {
                (true, _, true) | (false, true, _) => "consumer",
                (true, _, false) => "candidate",
                _ => "page",
            })
        })
    });
    let finish = [false, true].map(|more| {
        [false, true].map(|clear| {
            [false, true].map(|waiting| match (more, clear, waiting) {
                (true, _, _) => "drain",
                (false, true, false) => "done",
                _ => "wait",
            })
        })
    });
    let omitted = [false, true].map(|same_epoch| {
        [false, true].map(|nonzero| super::observation::omitted_totals_counted(same_epoch, nonzero))
    });
    json!({
        "source": source,
        "finish": finish,
        "retry_seconds": 0.01,
        "observed_source": ["page", "publication"],
        "proof": {
            "publication": ["confirmed", "complete", "healthy"],
            "page": ["unopposed", "counted", "complete", "healthy"],
            "consumer": ["quiet", "counted", "complete", "healthy"],
            "candidate": ["legacy_quiet", "counted", "complete", "healthy"]
        },
        "omitted_totals": omitted,
    })
}

/// Neither background observation nor a blocking shutdown wait may strand
/// a health exchange. A pending publication needs an explicit generation
/// before the resident can wait on it, even with a previous consumer.
fn scheduling() -> Value {
    let health = [false, true].map(|pending| [false, true].map(|ack| !pending && !ack));
    let background =
        [false, true].map(|attempted| [false, true].map(|published| !attempted && published));
    json!({
        "retirement": retirement(),
        "health_clear": health,
        "background": background,
        "poll": super::observation::poll_actions(),
    })
}

/// Resolve the fields in order against a single snapshot of the publication,
/// reader capabilities and outstanding health cursors. Sources are names of
/// host values. Null values are carried inside records but an omitted record
/// must not advertise a protocol to a legacy reader.
fn batch_layout() -> Value {
    let candidate_wait = super::HOOK_DIRECT_EVIDENCE_CANDIDATE_SHUTDOWN_WAIT_FEATURE;
    let wait = super::HOOK_DIRECT_EVIDENCE_SHUTDOWN_WAIT_FEATURE;
    json!({
        "operation": "hook_direct_evidence_commit",
        "capabilities": {"observe":OBSERVE, "health_transition":TRANSITION, "poll":POLL, "wait_supported":wait, "candidate_wait":candidate_wait},
        "flags": [
            ["observed", ["observe"]],
            ["transition", ["handoff", "observed", "health_transition"]],
            ["poll_cursor", ["polling", "observed", "poll"]],
            ["send_ack", ["handoff", "ack"]],
            ["send_check", ["check", "!send_ack", "pending"]],
            ["repair_checked", ["send_check", "repair"]],
            ["wait", ["select", "clear", "!attempted", "wait_supported"]],
            ["wait_candidate", ["select", "clear", "attempted", "generation", "candidate_wait"]]
        ],
        "fields": [
            [[], "budget_ms", "budget"],
            [[], "shutdown", "shutdown"],
            [["observed"], "observation", {"cursor":"cursor"}],
            [["poll_cursor"], "observation.poll", {"interval_seconds":"interval", "previous_wait_seconds":"previous_wait"}],
            [["transition"], "observation.health", {"pending":"pending", "native_check":"native"}],
            [["attempted"], "consumer_candidates", {"attempted":"candidate", "previous":"publication", "resident_generation":"generation"}],
            [["!attempted","published"], "consumer", {"resident_generation":"published_generation", "publication":"publication"}],
            [["send_ack"], "store_fatal_ack", "ack"],
            [["send_check"], "store_fatal_check", "pending"],
            [["repair_checked"], "recover_store", "yes"],
            [["select"], "recover_store", "yes"],
            [["wait"], "wait_for_quiescence", "yes"],
            [["wait_candidate"], "wait_for_quiescence", "yes"]
        ]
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
        "publication": publication(),
        "budget": {"timeout_ms": super::MAX_BATCH_MS, "reserve_ms": 250, "divisor": 4},
        "wire": super::batch_outcome::wire_contract(),
        "attempt": {
            "feature": crate::edge_receipt::POST_TOOL_EVIDENCE_ACK_FEATURE,
            "before_send": ["native_client_request_invalid", "native_client_pool_exhausted", "native_client_start_failed"],
            "before_write": ["native_policy_snapshot_not_current", "native_business_source_mutation_in_progress", "native_request_schema_unsupported"],
            "defer_uncertain": ([false, true].map(|continuation| [false, true].map(|route| !(continuation && route)))),
            "ack": ([false, true].map(|envelope| [false, true].map(|activity| [false, true].map(|receipt| envelope && (activity || receipt))))),
        },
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
        "batch_layout": batch_layout(),
        "writer_repair": super::observation::writer_repair_plan(),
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
        "scheduled": [super::HOOK_DIRECT_EVIDENCE_SCHEDULED_OBSERVATION_FEATURE, SCHEDULED, SELECT],
        "scheduling": scheduling(),
        "interval_seconds": super::consumer::POLL.as_secs_f64(),
        "max_idle_seconds": super::MAX_IDLE_POLL.as_secs_f64(),
        "idle_multiplier": super::IDLE_MULTIPLIER
    })
}

#[test]
fn worker_evidence_preserves_single_delivery_across_the_fence() {
    let routes = worker();
    assert_eq!(
        routes["UserPromptSubmit"]["completion"],
        json!(["invalid", "return"])
    );
    for (event, plan) in routes.as_object().unwrap() {
        assert_eq!(plan["dispatch"][0][1], json!(["direct", "edge"]));
        assert_eq!(plan["dispatch"][0][0], json!(["edge"]));
        assert_eq!(plan["dispatch"][1], json!([["edge"], ["edge"]]));
        for writer in 0..2 {
            for deferred in 0..2 {
                let uncertain = &plan["request"][1][deferred][writer];
                assert!(uncertain.as_object().unwrap().values().all(|v| v == false));
                assert_eq!(plan["immediate"][1][deferred][writer], json!([]));
            }
            assert_eq!(plan["claimed"][1][writer], json!([]));
            let held = &plan["request"][0][1][writer];
            assert!(held.as_object().unwrap().values().all(|v| v == false));
            let before = &plan["immediate"][0][1][writer];
            let after = &plan["claimed"][0][writer];
            if event == "PostToolUse" {
                assert_eq!(before, &json!(["post", "hold_receipt"]));
                assert_eq!(after, &json!(["receipt"]));
            } else {
                assert_eq!(&plan["immediate"][0][0][writer], after);
                assert!(!before.as_array().unwrap().contains(&json!("receipt")));
            }
        }
    }
}
