//! Select publisher reads without spawning a process under the publisher barrier.
//! Only the immutable instructions are packaged. Each read samples a live owner.
use serde_json::{json, Value};

pub(super) const SCHEMA: &str = "guard-workspace-binding.v1";

fn initial([publishing, proof]: [bool; 2]) -> &'static str {
    match (publishing, proof) {
        (false, _) => "store",
        (true, true) => "established",
        // A timed hook must still probe pending overlays before admission.
        (true, false) => "settled",
    }
}

fn observation([publishing, named, late, proof, proof_reader]: [bool; 5]) -> &'static str {
    match (publishing, named, late, proof, proof_reader) {
        (false, ..) => "store",
        // During reply grace only the current owner's workspace ACK counts.
        (true, true, true, ..) => "covered",
        (true, _, _, true, true) => "readiness",
        _ => "publication",
    }
}

fn preparation([covered_only, acknowledged, covered, pending]: [bool; 4]) -> Value {
    let (coverage, overlay) = if covered_only {
        (acknowledged, !acknowledged)
    } else {
        (covered, pending)
    };
    json!({"acknowledged": acknowledged, "covered_by_ack": coverage, "overlay_pending": overlay})
}

pub(super) fn program() -> Value {
    // The readiness reader supersedes the generic binding reader, even
    // when it returns no proof. Never fall back to a different publisher.
    let snapshot = "current_snapshot_binding";
    let full = "current_snapshot";
    let workspace = "current_covered_workspace_binding";
    let mut replies = Vec::new();
    for flags in 0..16 {
        let facts = std::array::from_fn(|i| flags & (1 << i) != 0);
        replies.push(json!([facts, preparation(facts)]));
    }
    json!({
        "schema": SCHEMA,
        "initial": super::table(initial),
        "observation": super::table(observation),
        "preparation": replies,
        "readers": {
            "store": [snapshot, full, "acked_snapshot_binding_for_store"],
            "publication": [snapshot, full],
            "readiness": ["current_workspace_readiness_binding", full],
            "global": [snapshot],
            "established": [workspace],
            "settled": [workspace],
            "covered": [workspace],
            "confirm": [workspace]
        },
        "workspace": {
            "established": {"established_only": true},
            "settled": {"settled_only": true},
            "covered": {},
            "confirm": {}
        },
        "pending": ["readiness", "publication"],
        "covered_only": ["covered", "established"]
    })
}
