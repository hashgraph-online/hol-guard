//! Read durable continuation evidence and acquire a lease in one transaction.
//! No adapter, callback or wait runs while the writer lock is held.
use super::{claim, string, Connection, StoreError, StoreResult};
use crate::continuation_authority_op::{application, replay_plan, request_offer};
use crate::runner_authority_op::{KindResult, ERR_INVALID};
use serde_json::{json, Value};

pub(crate) fn dispatch(args: &Value, home: &str) -> KindResult {
    let mut fields = args.as_object().ok_or(ERR_INVALID)?.clone();
    fields.remove("approval_decision");
    fields.insert("guard_home".into(), json!(home));
    fields.insert("call".into(), json!("store_begin"));
    super::evaluate(&Value::Object(fields))
}

fn lease(args: &Value) -> KindResult {
    let timeout = args["timeout_seconds"].as_f64().ok_or(ERR_INVALID)?;
    Ok(json!({
        "lease_seconds":(timeout + 5.0).max(30.0),
        "wait_seconds":timeout.clamp(0.0, 0.5),
    }))
}

// A probe describes current availability, not whether an earlier send succeeded.
// Reconstruct the exact historical binding only for replay. Never issue a lease
// or prepare a worker from this candidate.
fn completed_session(offer: &Value, args: &Value, prior: &Value) -> KindResult {
    let facts = &args["facts"];
    if offer["harness"] != "codex"
        || offer["capability"] != "retry-only"
        || args["action"] != "allow_once"
        || facts["headless"] != false
        || !facts["opaque_target_id"].is_string()
        || prior["continuation_capability"] != "session-resume"
        || !matches!(
            prior["continuation_status"].as_str(),
            Some("resumed" | "already_resumed")
        )
    {
        return Ok(Value::Null);
    }
    let mut candidate = offer.clone();
    candidate["capability"] = json!("session-resume");
    candidate["opaque_target_id"] = facts["opaque_target_id"].clone();
    let replay = replay_plan(&json!({"offer":candidate,"action":args["action"],"prior":prior}))?;
    if replay["result"].is_null() {
        return Ok(Value::Null);
    }
    Ok(json!({"offer":candidate,"result":replay["result"],"claim_id":null}))
}

// Allow more than the maximum acceptance, database and transport budgets.
// An expired matching claim may report an unconfirmed attempt, never resend it.
fn settlement_expired(args: &Value) -> bool {
    let timestamp = |key: &str| {
        args[key]
            .as_str()
            .and_then(guard_contracts::utc_timestamp_micros)
    };
    timestamp("now")
        .zip(timestamp("last_attempt_at"))
        .is_some_and(|(now, start)| now.saturating_sub(start) >= 120_000_000)
}

// A single resume row backs both probe outcomes. Serialize writers even
// when their offer hashes differ, under the same immediate transaction.
fn claim_session(connection: &Connection, args: &Value) -> StoreResult<Value> {
    // The resident can outlive the caller's lease. Even a matching owner
    // must wait for settlement rather than turn an in-flight send into failure.
    if args["send_status"] == "in_progress" && !settlement_expired(args) {
        return Ok(json!({"claim_id":null}));
    }
    let keys = [
        args["request_id"].clone(),
        args["action"].clone(),
        args["offer_hash"].clone(),
    ];
    let competing = crate::guard_store_db::query_all(connection,
        "select lease_expires_at from guard_continuation_claims where request_id=? and action=? and offer_hash<>? and state='claimed'",
        &keys)?;
    // The worker commits its send before the outer owner publishes evidence.
    // Lease expiry alone cannot revoke that owner's right to finish. A matching
    // session can still recover its own lease and observe the existing send.
    if !competing.is_empty()
        && matches!(
            args["send_status"].as_str(),
            Some("sent" | "already_sent" | "in_progress")
        )
    {
        return Ok(json!({"claim_id":null}));
    }
    let now = guard_contracts::utc_timestamp_micros(string(args, "now")?)
        .ok_or(StoreError::Invalid("continuation_time_invalid"))?;
    for row in &competing {
        let expiry = row
            .get("lease_expires_at")
            .and_then(Value::as_str)
            .and_then(guard_contracts::utc_timestamp_micros)
            .ok_or(StoreError::Invalid("continuation_lease_invalid"))?;
        if expiry > now {
            return Ok(json!({"claim_id":null}));
        }
    }
    let owner = claim(connection, args)?;
    if owner["claim_id"].is_string() && !competing.is_empty() {
        // An expired owner must not be able to commit after recovery.
        super::exec(connection,
            "delete from guard_continuation_claims where request_id=? and action=? and offer_hash<>? and state='claimed'",
            &keys)?;
    }
    Ok(owner)
}

// A disconnected owner may leave only the durable send row. Recover the
// original offer by its full claim hash, never by a fresh probe alone.
fn recover_send(
    connection: &Connection,
    offer: &Value,
    args: &Value,
    row: &Value,
) -> StoreResult<Option<Value>> {
    if offer["harness"] != "codex"
        || args["action"] != "allow_once"
        || row["resolution_action"] != "allow"
        || row["harness"] != "codex"
        || (row["status"] != "sent" && !crate::codex_request_resume_op::uncertain_delivery(row))
        || !matches!(
            offer["capability"].as_str(),
            Some("retry-only" | "session-resume")
        )
    {
        return Ok(None);
    }
    let Some(thread) = row["thread_id"].as_str() else {
        return Ok(None);
    };
    let target = crate::codex_request_resume_live::opaque_target(
        "codex",
        crate::guard_store_json::py_strip(thread),
    );
    if args["facts"]["opaque_target_id"] != target {
        return Ok(None);
    }
    let mut original = offer.clone();
    original["capability"] = json!("session-resume");
    original["opaque_target_id"] = json!(target);
    let hash =
        replay_plan(&json!({"offer":original})).map_err(StoreError::Invalid)?["offer_hash"].take();
    let claim = super::query_one(connection,
        "select claimed_at from guard_continuation_claims where request_id=? and action=? and offer_hash=? and state='claimed'",
        &[args["request_id"].clone(),args["action"].clone(),hash.clone()])?;
    let Some(claim) = claim else {
        return Ok(None);
    };
    if row["last_attempt_at"] != claim["claimed_at"] || !claim["claimed_at"].is_string() {
        return Ok(None);
    }
    Ok(Some(
        json!({"offer":original,"offer_hash":hash,"sent":row["status"]=="sent","attempt_at":claim["claimed_at"]}),
    ))
}

pub(super) fn begin(connection: &Connection, args: &Value) -> StoreResult<Value> {
    let request_id = string(args, "request_id")?;
    if request_id.is_empty() || !matches!(string(args, "action")?, "allow_once" | "block") {
        return Err(StoreError::Invalid("continuation_admission_invalid"));
    }
    let mut offer = request_offer(args).map_err(StoreError::Invalid)?["offer"].take();
    let prior = crate::codex_request_resume_store::resume(connection, request_id)?;
    let mut replay = replay_plan(&json!({
        "offer":offer, "action":args["action"], "snapshot_source":args["snapshot_source"], "prior":prior,
    })).map_err(StoreError::Invalid)?;
    if !replay["frozen_offer"].is_null() {
        offer = replay["frozen_offer"].take();
    }
    let valid = application::project(&json!({"op":"validate_offer","offer":offer}))
        .map_err(StoreError::Invalid)?;
    if valid["valid"] != true {
        return Err(StoreError::Invalid("continuation_admission_invalid"));
    }
    if !replay["result"].is_null() {
        return Ok(json!({"offer":offer, "result":replay["result"], "claim_id":null}));
    }
    if let Some(row) = prior.as_ref() {
        let completed = completed_session(&offer, args, row).map_err(StoreError::Invalid)?;
        if !completed.is_null() {
            return Ok(completed);
        }
    }
    let recovery = prior
        .as_ref()
        .map(|row| recover_send(connection, &offer, args, row))
        .transpose()?
        .flatten();
    if let Some(saved) = &recovery {
        offer = saved["offer"].clone();
        replay["offer_hash"] = saved["offer_hash"].clone();
    }
    let timing = lease(args).map_err(StoreError::Invalid)?;
    let notice = application::project(&json!({
        "op":"notification","request_id":request_id,"harness":offer["harness"],
    }))
    .map_err(StoreError::Invalid)?;
    let acquire = if offer["harness"] == "codex"
        && args["action"] == "allow_once"
        && matches!(
            offer["capability"].as_str(),
            Some("retry-only" | "session-resume")
        ) {
        claim_session
    } else {
        claim
    };
    let claimed = acquire(
        connection,
        &json!({
            "request_id":request_id,"action":args["action"],"now":args["now"],
            "offer_hash":replay["offer_hash"],"lease_seconds":timing["lease_seconds"],
            "last_attempt_at":prior.as_ref().and_then(|row| row.get("last_attempt_at")),
            "send_status":prior.as_ref().and_then(|row| row.get("status")),
        }),
    )?;
    // Only the lease owner receives execution instructions. Use the replay-selected
    // offer (including its frozen wait deadline), never the incoming offer.
    let mut response = json!({
        "offer":offer,"result":null,"claim_id":claimed["claim_id"],
        "wait_seconds":timing["wait_seconds"],"notice":notice,
    });
    if claimed["claim_id"].is_string() {
        let mut plan = owner_dispatch(&offer, args).map_err(StoreError::Invalid)?;
        if let Some(saved) = recovery {
            // Renew ownership and expiry, retaining the attempt timestamp in
            // this transaction if recovery itself exits before publication.
            super::exec(connection,
                "update guard_continuation_claims set claimed_at=? where request_id=? and offer_hash=? and action=? and claim_id=?",
                &[saved["attempt_at"].clone(),args["request_id"].clone(),replay["offer_hash"].clone(),args["action"].clone(),claimed["claim_id"].clone()])?;
            plan["check_cancel"] = json!(false);
            plan["recheck_cancel"] = json!(false);
            let mut result = plan["worker"]["fallback"].take();
            if !result.is_object() {
                return Err(StoreError::Invalid(ERR_INVALID));
            }
            if saved["sent"] == true {
                result["status"] = json!("already_resumed");
                result["reason"] = json!("already_sent");
            } else {
                result["reason"] = json!("codex_app_server_unconfirmed");
            }
            plan.as_object_mut()
                .ok_or(StoreError::Invalid(ERR_INVALID))?
                .remove("worker");
            plan["result"] = result;
        }
        response["dispatch"] = plan;
    }
    Ok(response)
}

fn owner_dispatch(offer: &Value, args: &Value) -> KindResult {
    let mut inputs = json!({
        "op":"dispatch", "offer":offer, "action":args["action"], "attached_hook_waits":true,
        "now":args["facts"].get("now").unwrap_or(&args["now"]),
    });
    let mut plan = application::project(&inputs)?;
    if plan.get("error").is_some() {
        return Err(ERR_INVALID);
    }
    if plan["result"].is_null() {
        inputs["op"] = json!("prepare_worker");
        inputs["now"] = args["now"].clone();
        let worker = application::project(&inputs)?;
        if worker["retry"] == true {
            plan["pending"] = crate::continuation_authority_op::public::pending_claim(&inputs)?;
            plan["worker"] = worker;
        } else {
            plan["result"] = worker["fallback"].clone();
        }
    }
    Ok(plan)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conflicting_probe_verdicts_share_one_lease_and_fence_expired_owners() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch("create table guard_continuation_claims(request_id text,offer_hash text,action text,state text,claimed_at text,lease_expires_at text,claim_id text,evidence_id text,primary key(request_id,offer_hash,action))").unwrap();
        let mut args = json!({"request_id":"request","action":"allow_once","offer_hash":"retry",
            "now":"2026-10-01T00:00:00+00:00","lease_seconds":30.0,"new_claim_id":"first"});
        assert_eq!(claim_session(&db, &args).unwrap()["claim_id"], "first");
        args["offer_hash"] = json!("session");
        args["new_claim_id"] = json!("next");
        assert!(claim_session(&db, &args).unwrap()["claim_id"].is_null());
        args["now"] = json!("2026-10-01T00:00:31+00:00");
        assert_eq!(claim_session(&db, &args).unwrap()["claim_id"], "next");
        args["offer_hash"] = json!("retry");
        assert!(claim_session(&db, &args).unwrap()["claim_id"].is_null());
        args["now"] = json!("2026-10-01T00:01:02+00:00");
        for status in ["in_progress", "sent", "already_sent"] {
            args["send_status"] = json!(status);
            assert!(claim_session(&db, &args).unwrap()["claim_id"].is_null());
        }
        args["offer_hash"] = json!("session");
        args["send_status"] = json!("in_progress");
        args["new_claim_id"] = json!("too-early");
        assert!(claim_session(&db, &args).unwrap()["claim_id"].is_null());
        let owner: String = db
            .query_row(
                "select claim_id from guard_continuation_claims where offer_hash='session'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(owner, "next");
        args["last_attempt_at"] = json!("2026-10-01T00:00:31+00:00");
        assert!(claim_session(&db, &args).unwrap()["claim_id"].is_null());
        args["now"] = json!("2026-10-01T00:02:32+00:00");
        assert_eq!(claim_session(&db, &args).unwrap()["claim_id"], "too-early");
        let count: i64 = db
            .query_row(
                "select count(*) from guard_continuation_claims where claim_id='first'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(count, 0);
    }

    #[test]
    fn recovery_requires_an_attempt_that_may_have_reached_the_chat() {
        use crate::codex_request_resume_op::uncertain_delivery;
        for reason in [
            "socket_not_available",
            "unsafe_socket_path",
            "session_target_changed",
        ] {
            assert!(!uncertain_delivery(
                &json!({"status":"failed","reason":reason})
            ));
        }
        for reason in [
            "turn_start_timeout",
            "TimeoutError",
            "missing_turn_start_response",
        ] {
            assert!(uncertain_delivery(
                &json!({"status":"failed","reason":reason})
            ));
        }
    }

    #[test]
    fn replay_requires_the_same_session_and_action() {
        let mut args = json!({"action":"allow_once","facts":{"headless":false,"opaque_target_id":"target-00000001"}});
        let mut offer = json!({"correlation_id":"gcr_00000000-0000-4000-8000-000000000001",
            "contract_version":"guard.harness-continuation.v2","harness":"codex",
            "capability":"session-resume","original_hook_attached":false,
            "opaque_target_id":"target-00000001","wait_deadline":null});
        let plan = replay_plan(&json!({"offer":offer})).unwrap();
        let mut prior = json!({"continuation_action":"allow_once","continuation_status":"resumed",
            "continuation_capability":"session-resume","continuation_offer_hash":plan["offer_hash"],
            "continuation_completed_at":"2026-10-01T00:00:00+00:00",
            "continuation_evidence":[{"evidenceId":"evidence-success"}]});
        offer["capability"] = json!("retry-only");
        offer["opaque_target_id"] = Value::Null;
        let answer = completed_session(&offer, &args, &prior).unwrap();
        assert_eq!(answer["result"]["evidence_id"], "evidence-success");
        assert!(answer["claim_id"].is_null() && answer.get("dispatch").is_none());
        prior["continuation_action"] = json!("block");
        assert!(completed_session(&offer, &args, &prior).unwrap().is_null());
        prior["continuation_action"] = json!("allow_once");
        args["facts"]["opaque_target_id"] = json!("target-00000002");
        assert!(completed_session(&offer, &args, &prior).unwrap().is_null());
    }

    #[test]
    fn only_an_eligible_session_receives_a_worker_plan() {
        let mut offer = json!({
            "correlation_id":"gcr_00000000-0000-4000-8000-000000000001",
            "contract_version":"guard.harness-continuation.v2", "harness":"codex",
            "capability":"session-resume", "original_hook_attached":false,
            "opaque_target_id":"target-00000001"
        });
        let mut args = json!({"action":"allow_once","now":"2026-10-01T00:00:00+00:00"});
        let plan = owner_dispatch(&offer, &args).unwrap();
        assert!(plan["result"].is_null());
        assert_eq!(plan["worker"]["retry"], true);
        assert_eq!(plan["pending"]["continuationStatus"], "waiting");
        let fallback = &plan["worker"]["fallback"];
        assert_eq!(fallback["reason"], "codex_app_server_failed");
        assert_eq!(fallback["correlation_id"], offer["correlation_id"]);
        assert_eq!(fallback["completed_at"], args["now"]);
        assert!(fallback["evidence_id"].is_string());

        args["action"] = json!("block");
        let blocked = owner_dispatch(&offer, &args).unwrap();
        assert_eq!(blocked["result"]["status"], "blocked_not_resumed");
        assert!(blocked.get("worker").is_none());

        args["action"] = json!("allow_once");
        offer["harness"] = json!("other");
        let manual = owner_dispatch(&offer, &args).unwrap();
        assert_eq!(manual["result"]["status"], "manual_retry_required");
        assert!(manual.get("worker").is_none());
    }

    #[test]
    fn frozen_wait_window_prevents_a_second_send() {
        let offer = json!({
            "correlation_id":"gcr_00000000-0000-4000-8000-000000000001",
            "contract_version":"guard.harness-continuation.v2", "harness":"codex",
            "capability":"suspended-response", "original_hook_attached":true,
            "wait_deadline":"2026-10-01T00:00:01+00:00"
        });
        let mut args = json!({"action":"allow_once","now":"2026-10-01T00:00:00+00:00"});
        let live = owner_dispatch(&offer, &args).unwrap();
        assert_eq!(live["result"]["status"], "waiting");
        assert!(live.get("worker").is_none());
        args["now"] = offer["wait_deadline"].clone();
        let expired = owner_dispatch(&offer, &args).unwrap();
        assert_eq!(expired["result"]["reason"], "wait_window_expired");
        assert!(expired.get("worker").is_none());
    }

    #[test]
    fn contention_wait_is_bounded_and_lease_covers_the_adapter() {
        for (timeout, seconds, wait) in [
            (0.0, 30.0, 0.0),
            (0.1, 30.0, 0.1),
            (5.0, 30.0, 0.5),
            (55.0, 60.0, 0.5),
        ] {
            let args = json!({"timeout_seconds":timeout});
            let plan = lease(&args).unwrap();
            assert_eq!(plan["lease_seconds"], seconds);
            assert_eq!(plan["wait_seconds"], wait);
        }
    }
}
