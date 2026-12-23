//! `settle_claimed_native_allow`: settle a once-approval the caller says it
//! was granted for this exact native request, in one store call.
//!
//! The retry names the request identity its allow was saved under. The
//! identity must equal it, then:
//!
//! 1. the exact unexpired local-once allow for that identity is read without
//!    claiming it (the `local_once_only` policy lookup), and must answer the
//!    named approval request when one is given;
//! 2. a live completion (`claim_saved_approval` false) accepts it as is; any
//!    other retry spends it, consuming the once-approval;
//! 3. without a local allow, only a live completion naming its request may
//!    accept the exact Cloud Review allow issued for that request. That allow
//!    must carry this harness, artifact, identity and workspace; the
//!    completion consumes it afterwards.
//!
//! The caller keeps the integrity key in the keyring and ships it; a missing
//! key reads as no authority. Any refusal answers `false`.
//!
//! `settle_claimed_native_review` runs it between a retry's Keep blocked
//! check and its approve-once spend, so a claimed retry is one store call.

use std::path::Path;

use guard_contracts::{
    ClaimEvidenceBindingV1, PolicyDecisionLookupRequestV1, POLICY_DECISION_LOOKUP_REQUEST_SCHEMA,
};
use rusqlite::Connection;
use serde_json::{json, Map, Value};

use crate::claim_reuse::{claim_approval_reuse_decisions_then, ClaimEvidence};
use crate::guard_store_args::Args;
use crate::guard_store_db::{StoreError, StoreResult};
use crate::guard_store_exact_cloud_apply::integrity_material;
use crate::hook_review_pause_op::PauseContinuation;
use crate::local_store_read::STORE_FILE_NAME;
use crate::policy_decision_lookup_op::{computed_workspace_policy_key, evaluate_non_consuming};
use crate::resident_transport::constant_time_eq;

pub(crate) fn settle(
    connection: &Connection,
    guard_home: &str,
    args: &Args<'_>,
) -> StoreResult<Value> {
    settle_with(
        connection,
        guard_home,
        args,
        args.flag("claim_saved_approval")?,
    )
}

/// `settle` with whether the retry claims given by the caller.
fn settle_with(
    connection: &Connection,
    guard_home: &str,
    args: &Args<'_>,
    claim: bool,
) -> StoreResult<Value> {
    let harness = args.str("harness")?;
    let artifact_id = args.str("artifact_id")?;
    let workspace = args.opt_str("workspace")?;
    let identity = args.opt_str("identity")?;
    let claimed_hash = args.str("claimed_saved_allow_hash")?;
    let request_id = args.opt_str("claimed_approval_request_id")?;
    let now = guard_contracts::canonical_utc_timestamp(args.str("now")?)
        .ok_or(StoreError::Invalid("claimed_native_allow_time_invalid"))?;
    let Some(identity) =
        identity.filter(|identity| constant_time_eq(identity.as_bytes(), claimed_hash.as_bytes()))
    else {
        return Ok(json!(false));
    };
    let Some((key, key_id)) = integrity_material(args)? else {
        return Ok(json!(false));
    };
    let key_b64 = args.str("integrity_key_b64")?;
    let request = PolicyDecisionLookupRequestV1 {
        schema: POLICY_DECISION_LOOKUP_REQUEST_SCHEMA.to_owned(),
        request_id: String::new(),
        store_path: Path::new(guard_home)
            .join(STORE_FILE_NAME)
            .to_string_lossy()
            .into_owned(),
        guard_home: guard_home.to_owned(),
        harness: harness.to_owned(),
        artifact_id: Some(artifact_id.to_owned()),
        artifact_hash: Some(identity.to_owned()),
        workspace: workspace.map(str::to_owned),
        publisher: None,
        now: now.clone(),
        runtime_exact_match_context: None,
        consume_one_shot: false,
        local_once_only: true,
        // The exact peek never refreshes the policy integrity state.
        integrity_state: Some(json!({})),
        integrity_key_b64: None,
        integrity_key_id: None,
        local_once_integrity_key_b64: Some(key_b64.to_owned()),
        local_once_integrity_key_id: Some(key_id.to_owned()),
        policy_bundle_decision_identities: None,
        exception_workspace: None,
        cloud_exception_bundle: Default::default(),
        probe_groups: None,
        portable_workspace: None,
        evidence_binding: None,
    };
    let Ok(lookup) = evaluate_non_consuming(&request, connection) else {
        return Ok(json!(false));
    };
    let decision = &lookup["decision"];
    if !allows_request(decision, request_id) {
        // A Cloud Review allow is stored apart from local approvals and only
        // answers to the request it was issued for. The live completion that
        // asks without claiming consumes it afterwards; a retry that would
        // claim it here is left to the ordinary path.
        let Some(request_id) = request_id.filter(|_| !claim) else {
            return Ok(json!(false));
        };
        let target = Target {
            harness,
            artifact_id,
            workspace,
            identity,
        };
        return exact_cloud_allow(
            connection,
            request_id,
            &now,
            (key.as_slice(), key_id),
            &target,
        );
    }
    if !claim {
        return Ok(json!(true));
    }
    if decision
        .get("approval_id")
        .and_then(Value::as_str)
        .is_none()
    {
        return Ok(json!(false));
    }
    let evidence = ClaimEvidence {
        integrity_state: None,
        integrity_key: None,
        integrity_key_id: None,
        local_once_key: Some(key.as_slice()),
        local_once_key_id: Some(key_id),
        policy_bundle_identities: None,
    };
    // `claim_evidence_binding(connection, bundle=False)`: a local-once member
    // needs neither the policy state nor the bundle re-read.
    let binding = ClaimEvidenceBindingV1::default();
    // The answer-by time is checked again under the claim's write lock, just
    // before it commits, so a claim that waited out the deadline rolls back.
    let claimed = claim_approval_reuse_decisions_then(
        connection,
        std::slice::from_ref(decision),
        &now,
        &evidence,
        &|connection, members| {
            crate::claim_reuse_binding::evidence_is_bound(
                connection,
                members,
                &evidence,
                Some(&binding),
            )
        },
        true,
        &mut |locked| {
            if args.raw("pause_plan").is_some()
                && !matches!(
                    crate::guard_store_native_review_consume::matching_block(locked, args),
                    Ok(Value::Bool(false))
                )
            {
                return Ok(None);
            }
            let late =
                crate::guard_store_native_review_consume::past_spend_deadline(args).unwrap_or(true);
            Ok((!late).then_some(()))
        },
    )?;
    Ok(json!(claimed.is_some()))
}

/// `settle_claimed_native_review`: a claimed retry's whole settle in one
/// store call, in the order the daemon ran it as three: the Keep blocked
/// check, the claimed allow (`settle`), then, for a retry that claims, the
/// approve-once spend under the write lock it takes itself. Answers
/// `"blocked"`, `"allowed"` or `null`, as `settle_native_review_reuse` does.
///
/// A claiming retry may carry `spend_before_ms`. One that reaches the store
/// after that time claims and spends nothing. A non-spending live completion
/// can request its pause disposition with the same lookup.
pub(crate) fn settle_review(
    connection: &Connection,
    guard_home: &str,
    args: &Args<'_>,
) -> StoreResult<Value> {
    let Some(raw_plan) = args.raw("pause_plan") else {
        return settle_review_outcome(connection, guard_home, args);
    };
    if args.flag("claim_saved_approval")? || args.raw("spend_before_ms").is_some() {
        return Err(StoreError::Invalid("native_hook_review_pause_plan_invalid"));
    }
    let plan = PauseContinuation::from_wire(raw_plan)?;
    Ok(plan.preview(settle_review_outcome(connection, guard_home, args)?))
}

/// The worker defers the claim until it verifies the final binding. Direct
/// callers that claim here may only spend the exact local approval. Never
/// substitute an unrelated inbox approval if that claim disappears.
pub(crate) fn select_review(
    connection: &Connection,
    guard_home: &str,
    args: &Args<'_>,
) -> StoreResult<Value> {
    let invalid = || StoreError::Invalid("native_hook_review_pause_plan_invalid");
    let plan = PauseContinuation::from_wire(args.raw("pause_plan").ok_or_else(invalid)?)?;
    let claim = args.flag("claim_saved_approval")?;
    if !claim && args.raw("spend_before_ms").is_some() {
        return Err(invalid());
    }
    if plan.action(true) != "reuse" {
        return Ok(plan.preview(Value::Null));
    }
    use crate::guard_store_native_review_consume as consume;
    let normalized = normalized_args(args)?;
    let args = Args(&normalized);
    if consume::matching_block(connection, &args)? == Value::Bool(true) {
        return Ok(plan.preview(json!("blocked")));
    }
    let late = claim && consume::past_spend_deadline(&args)?;
    if !late && claimed_allow(connection, guard_home, &args, claim)? {
        return Ok(plan.preview(json!("allowed")));
    }
    let pending = claim
        && consume::past_spend_deadline(&args)?
        && claimed_allow(connection, guard_home, &args, false)?;
    if consume::matching_block(connection, &args)? == Value::Bool(true) {
        return Ok(plan.preview(json!("blocked")));
    }
    Ok(plan.preview(json!(pending.then_some("pending"))))
}

fn settle_review_outcome(
    connection: &Connection,
    guard_home: &str,
    args: &Args<'_>,
) -> StoreResult<Value> {
    let normalized = normalized_args(args)?;
    let args = Args(&normalized);
    use crate::guard_store_native_review_consume as consume;
    if consume::matching_block(connection, &args)? == Value::Bool(true) {
        return Ok(json!("blocked"));
    }
    let claim = args.flag("claim_saved_approval")?;
    if !(claim && consume::past_spend_deadline(&args)?) {
        // A claimed allow that cannot be read is no allow; the approve-once
        // spend still runs, as it did when the daemon asked for each step on
        // its own.
        if claimed_allow(connection, guard_home, &args, claim)? {
            return Ok(json!("allowed"));
        }
        if !claim {
            return Ok(Value::Null);
        }
        // The block check runs again with the spend, as one transaction, and
        // so does the answer-by time: a spend that waited out the deadline
        // for the write lock spends nothing.
        connection.execute_batch("BEGIN IMMEDIATE")?;
        let settled = if consume::past_spend_deadline(&args).unwrap_or(true) {
            Ok(None)
        } else {
            consume::settled(connection, &args, true).map(Some)
        };
        connection.execute_batch(if matches!(settled, Ok(Some(_))) {
            "COMMIT"
        } else {
            "ROLLBACK"
        })?;
        if let Some(settled) = settled? {
            return Ok(settled);
        }
    }
    // Late: only read. Either approval stays for the next retry, unless a
    // Keep blocked was resolved while this retry was being answered.
    let waiting = claimed_allow(connection, guard_home, &args, false)?
        || consume::unspent_allow(connection, &args)? == Value::Bool(true);
    if consume::matching_block(connection, &args)? == Value::Bool(true) {
        return Ok(json!("blocked"));
    }
    Ok(if waiting {
        json!("pending")
    } else {
        Value::Null
    })
}

/// A reviewed response only needs a final spend if the caller can claim and
/// the resident actually granted an approval. A distinct method prevents an
/// older store from treating missing review evidence as an authorized spend.
pub(crate) fn finish_review(
    connection: &Connection,
    guard_home: &str,
    args: &Args<'_>,
) -> StoreResult<Value> {
    let status = args
        .raw("final_review")
        .and_then(|review| review.get("approval_reuse_status"));
    if !args.flag("claim_saved_approval")? || !crate::native_admitted_call::accepted(status) {
        return Ok(json!("unchanged"));
    }
    let outcome = settle_review_outcome(connection, guard_home, args)?;
    if outcome == "pending" && args.flag("render_expired_retry")? {
        return crate::hook_review_pause_op::pending_response(args);
    }
    Ok(outcome)
}

/// Normalize the raw hook payload used by the daemon retry adapter into the
/// same identity fields the established claimed-review owner consumes.
fn normalized_args(args: &Args<'_>) -> StoreResult<Map<String, Value>> {
    let mut normalized = args.0.clone();
    let Some(payload) = args.raw("payload") else {
        return Ok(normalized);
    };
    let harness = args.str("harness")?;
    let facts = crate::hook_payload_facts_op::review_facts(
        payload
            .as_object()
            .ok_or(StoreError::Invalid("native_hook_payload_facts_invalid"))?,
        harness,
        None,
    );
    let identity = args.str("identity")?;
    normalized.insert("artifact_id".to_owned(), json!(facts.artifact_id));
    normalized.insert("artifact_name".to_owned(), json!(facts.tool_name));
    normalized.insert("launch_target".to_owned(), json!(facts.launch_target));
    normalized.insert("artifact_hash".to_owned(), json!(identity));
    Ok(normalized)
}

/// `settle_with`, with a failure read as no claimed allow and any transaction
/// it left open rolled back.
fn claimed_allow(
    connection: &Connection,
    guard_home: &str,
    args: &Args<'_>,
    claim: bool,
) -> StoreResult<bool> {
    match settle_with(connection, guard_home, args, claim) {
        Ok(Value::Bool(true)) => Ok(true),
        Err(_) if !connection.is_autocommit() => {
            connection.execute_batch("ROLLBACK")?;
            Ok(false)
        }
        Ok(_) | Err(_) => Ok(false),
    }
}

fn allows_request(decision: &Value, request_id: Option<&str>) -> bool {
    decision.get("action").and_then(Value::as_str) == Some("allow")
        && request_id
            .is_none_or(|id| decision.get("request_id").and_then(Value::as_str) == Some(id))
}

struct Target<'a> {
    harness: &'a str,
    artifact_id: &'a str,
    workspace: Option<&'a str>,
    identity: &'a str,
}

fn exact_cloud_allow(
    connection: &Connection,
    request_id: &str,
    now: &str,
    (key, key_id): (&[u8], &str),
    target: &Target<'_>,
) -> StoreResult<Value> {
    // One consistent view of the request and the allow issued for it.
    connection.execute_batch("BEGIN")?;
    let decision = crate::guard_store_exact_cloud_peek::verified_decision(
        connection, request_id, now, key, key_id,
    );
    connection.execute_batch("ROLLBACK")?;
    let decision = decision?;
    if !allows_request(&decision, Some(request_id)) {
        return Ok(json!(false));
    }
    let text = |field: &str| decision.get(field).and_then(Value::as_str);
    let stored_hash = text("artifact_hash").unwrap_or_default();
    Ok(json!(
        text("harness") == Some(target.harness)
            && text("artifact_id") == Some(target.artifact_id)
            && !stored_hash.is_empty()
            && constant_time_eq(stored_hash.as_bytes(), target.identity.as_bytes())
            && text("workspace").map(str::to_owned)
                == computed_workspace_policy_key(target.workspace)
    ))
}
