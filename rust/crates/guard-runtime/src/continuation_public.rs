//! Public continuation responses never carry operation metadata or a delivery lease.
use super::{make_result, project, request_offer, snapshot, KindResult, ERR_INVALID};
use serde_json::{json, Value};

pub(super) fn replay_completed_at(value: &str) -> Option<String> {
    // Preserve the established spelling; older stored rows can also use
    // offset seconds or a comma fraction accepted by the store parser.
    guard_contracts::canonical_utc_timestamp(value)
        .and_then(|canonical| crate::guard_store_json::add_seconds_isoformat(&canonical, 0))
        .or_else(|| crate::guard_store_json::add_seconds_utc_isoformat(value, 0))
}

pub(crate) fn offer_fields(offer: &Value) -> Value {
    json!({
        "correlationId": offer["correlation_id"],
        "capability": offer["capability"],
        "hookAttached": offer["original_hook_attached"],
        "opaqueTargetId": offer["opaque_target_id"],
        "waitDeadline": offer["wait_deadline"],
    })
}

pub(crate) fn public_offer(args: &Value) -> KindResult {
    let answer = request_offer(args)?;
    let fields = offer_fields(&answer["offer"]);
    if snapshot(&fields) != fields {
        return Err(ERR_INVALID);
    }
    let target = &fields["opaqueTargetId"];
    if !target.is_null() && !super::application::opaque(target) {
        return Err(ERR_INVALID);
    }
    Ok(fields)
}

pub(crate) fn evidence_id() -> Result<String, &'static str> {
    let mut bytes = [0_u8; 16];
    getrandom::fill(&mut bytes).map_err(|_| "continuation_random_failed")?;
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Ok(format!("evidence-{}", hex::encode(bytes)))
}

/// The other caller owns the claim. Project a transient answer without writing
/// an attempt, notifying the user or trying to resume the session again.
pub(crate) fn pending_claim(args: &Value) -> KindResult {
    let offer = &args["offer"];
    let now = args["now"].as_str().ok_or(ERR_INVALID)?;
    guard_contracts::utc_timestamp_micros(now).ok_or(ERR_INVALID)?;
    let result = make_result(
        offer,
        "waiting",
        "continuation_claimed",
        &json!({"now": now, "evidence_id": evidence_id()?}),
    );
    let mut projection = project(&json!({
        "offer": offer, "result": result, "action": args["action"],
    }))?;
    Ok(projection["replayed_payload"].take())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_projections_are_client_local_and_home_bound() {
        use crate::runner_authority_op::client_identity;
        let home = std::env::temp_dir();
        let state = home.join("native-runtime");
        for (kind, args, field) in [
            (
                "continuation_public_offer",
                json!({"request_id":"approval", "facts":{"harness":"pi"}}),
                "capability",
            ),
            (
                "continuation_pending_claim",
                json!({"offer":{"harness":"pi","capability":"retry-only",
                               "correlation_id":"gcr_00000000-0000-4000-8000-000000000001"},
                       "now":"2026-10-29T01:00:00+00:00","action":"allow_once"}),
                "continuationStatus",
            ),
        ] {
            let wire = serde_json::to_vec(&json!({"operation":"runner_authority","request":{
                "schema":guard_contracts::RUNNER_AUTHORITY_REQUEST_SCHEMA,
                "guard_home":home,"request_id":"wire","kind":kind,"args":args,
            }}))
            .unwrap();
            let reply = client_identity(&state, &wire).unwrap().unwrap();
            let value: Value = serde_json::from_slice(&reply).unwrap();
            assert!(value["payload"][field].is_string());
            assert!(client_identity(&state.join("other"), &wire)
                .unwrap()
                .is_err());
        }
    }

    #[test]
    fn public_offer_validates_targets_and_limits_fields() {
        let mut args = json!({
            "request_id": "approval",
            "facts": {"harness": "codex", "session_target_verified": true,
                      "opaque_target_id": "session_123", "metadata": "private"},
        });
        let fields = public_offer(&args).unwrap();
        assert_eq!(fields.as_object().unwrap().len(), 5);
        assert_eq!(fields["opaqueTargetId"], "session_123");
        assert_eq!(fields["capability"], "session-resume");
        for invalid in [
            json!("bad"),
            json!("session/path"),
            Value::Null,
            json!("a".repeat(129)),
        ] {
            args["facts"]["opaque_target_id"] = invalid;
            assert!(public_offer(&args).is_err());
        }
        args["facts"]["headless"] = json!(true);
        let headless = public_offer(&args).unwrap();
        assert_eq!(headless["capability"], "retry-only");
        assert!(headless["opaqueTargetId"].is_null());
    }

    #[test]
    fn pending_claim_returns_only_public_replay_with_fresh_evidence() {
        let args = json!({
            "offer": {"harness":"codex", "capability":"session-resume",
                      "correlation_id":"gcr_00000000-0000-4000-8000-000000000001"},
            "now":"2026-10-29T01:00:00+00:00","action":"allow_once",
        });
        let first = pending_claim(&args).unwrap();
        assert_eq!(first["continuationStatus"], "waiting");
        assert_eq!(first["continuationReason"], "continuation_claimed");
        assert_eq!(first["codexResume"]["reason"], "live_hook_waiting");
        assert_eq!(first["continuationCompletedAt"], args["now"]);
        assert_eq!(
            first["continuationEvidenceId"],
            first["codexResume"]["evidenceId"]
        );
        assert_ne!(
            first["continuationEvidenceId"],
            pending_claim(&args).unwrap()["continuationEvidenceId"]
        );
        assert!(first.get("events").is_none());
        assert!(first.get("localManualRetryNotification").is_none());
    }
}
