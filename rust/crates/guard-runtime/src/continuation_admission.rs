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
    let timing = lease(args).map_err(StoreError::Invalid)?;
    let notice = application::project(&json!({
        "op":"notification","request_id":request_id,"harness":offer["harness"],
    }))
    .map_err(StoreError::Invalid)?;
    let claimed = claim(
        connection,
        &json!({
            "request_id":request_id,"action":args["action"],"now":args["now"],
            "offer_hash":replay["offer_hash"],"lease_seconds":timing["lease_seconds"],
        }),
    )?;
    Ok(json!({
        "offer":offer,"result":null,"claim_id":claimed["claim_id"],
        "wait_seconds":timing["wait_seconds"],"notice":notice,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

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
