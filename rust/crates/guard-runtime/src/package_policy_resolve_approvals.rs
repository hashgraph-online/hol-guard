//! Which saved package approvals may satisfy a `require-reapproval` request.

use guard_command::effect_decision::GuardAction;
use guard_contracts::PackagePolicyResolveRequestV1;
use serde_json::{Map, Value};

use super::{field_or_null, has_token, is_int, non_empty_text, text_is, LOCAL_HARNESS};

/// A saved row speaks for this request's artifact when its context token is
/// valid and, if it names an artifact, that artifact is the requested one. The
/// reuse validation refuses a token whose content differs, so a changed
/// artifact still earns a fresh approval whatever scope saved the row.
fn binds_request_artifact(decision: &Map<String, Value>, artifact_id: &str) -> bool {
    has_token(decision)
        && non_empty_text(decision, "artifact_id").is_none_or(|saved| saved == artifact_id)
}

pub(super) fn is_fresh_artifact_approval(
    decision: &Map<String, Value>,
    request: Option<&Value>,
) -> bool {
    if !(is_int(decision.get("decision_id"))
        && text_is(decision, "source", "approval-gate")
        && text_is(decision, "scope", "artifact")
        && decision.get("expires_at").is_some_and(Value::is_string))
    {
        return false;
    }
    if non_empty_text(decision, "request_id").is_some() {
        return request
            .and_then(Value::as_object)
            .is_some_and(|row| text_is(row, "resolution_scope", "artifact"));
    }
    decision.get("harness").and_then(Value::as_str) == Some(LOCAL_HARNESS)
        && decision
            .get("artifact_id")
            .and_then(Value::as_str)
            .is_some_and(|id| id.starts_with(&format!("{LOCAL_HARNESS}:project:package-request:")))
        && has_token(decision)
}

/// A retained allow bound to the request's artifact, whatever scope saved it.
/// Only a row with no expiry qualifies: an expiring grant is the short-lived
/// one handled above, and the claim transaction deletes expiring rows, so a
/// durable rule is never selected through this path with an expiry.
pub(super) fn is_durable_exact_artifact_approval(
    decision: &Map<String, Value>,
    artifact_id: &str,
) -> bool {
    is_int(decision.get("decision_id"))
        && text_is(decision, "action", "allow")
        && text_is(decision, "source", "approval-gate")
        && field_or_null(decision, "expires_at").is_null()
        && binds_request_artifact(decision, artifact_id)
}

/// The exact Cloud allow a waiting install read for its own request. Only the
/// install that queued the request asks for it, so a later retry never sees
/// one; the allow must name the artifact being resolved, and the request must
/// be the resolved package request it answers.
pub(super) fn is_waited_exact_cloud_package_approval(
    decision: &Map<String, Value>,
    request: Option<&Value>,
    artifact_id: &str,
) -> bool {
    let Some(request_id) = non_empty_text(decision, "request_id") else {
        return false;
    };
    if !(text_is(decision, "authority_kind", "exact-cloud")
        && text_is(decision, "action", "allow")
        && text_is(decision, "artifact_id", artifact_id)
        && non_empty_text(decision, "approval_id").is_some())
    {
        return false;
    }
    request.and_then(Value::as_object).is_some_and(|row| {
        text_is(row, "request_id", request_id)
            && text_is(row, "artifact_type", "package_request")
            && text_is(row, "status", "resolved")
            && text_is(row, "resolution_action", "allow")
            && text_is(row, "resolution_scope", "artifact")
            && field_or_null(row, "artifact_id") == field_or_null(decision, "artifact_id")
            && field_or_null(row, "artifact_hash") == field_or_null(decision, "artifact_hash")
    })
}

pub(super) fn is_legacy_package_local_approval(
    decision: &Map<String, Value>,
    request: Option<&Value>,
) -> bool {
    if non_empty_text(decision, "approval_id").is_none()
        || non_empty_text(decision, "request_id").is_none()
        || !field_or_null(decision, "workspace").is_null()
    {
        return false;
    }
    request.and_then(Value::as_object).is_some_and(|row| {
        text_is(row, "artifact_type", "package_request")
            && text_is(row, "status", "resolved")
            && text_is(row, "resolution_action", "allow")
            && text_is(row, "resolution_scope", "artifact")
            && field_or_null(row, "artifact_id") == field_or_null(decision, "artifact_id")
            && field_or_null(row, "artifact_hash") == field_or_null(decision, "artifact_hash")
    })
}

/// A legacy local row is consumed only by its special local claim; the
/// generic daemon and batch claims retain reusable package local-once rows.
pub(super) fn consuming_blood_approval(
    decision: Option<&Map<String, Value>>,
    request: &PackagePolicyResolveRequestV1,
    fresh_artifact: bool,
    legacy_local: bool,
    waited_exact_cloud: bool,
    special_one_shot_claims: bool,
    daemon_authority: bool,
) -> bool {
    let Some(row) = decision else {
        return false;
    };
    let special =
        special_one_shot_claims && (waited_exact_cloud || (legacy_local && !daemon_authority));
    if !text_is(row, "action", "allow")
        || !update_once(row, request.approval_request.as_ref(), request, special)
    {
        return false;
    }
    special
        || (fresh_artifact
            && crate::approval_proof_op::claim_disposition(row)
                .is_some_and(|d| d.as_str() == "consumed"))
}

/// A fresh unresolved request still uses its ordinary Review. Only actual
/// saved/rejected authority needs the stronger reapproval floor.
pub(super) fn blood_review_floor(
    request: &PackagePolicyResolveRequestV1,
    effective: GuardAction,
) -> GuardAction {
    let floor = if request.decision.is_some()
        || request.ignored_integrity
        || request.diagnosed_reason.is_some()
        || request.diagnosed_stored_hash.is_some()
        || request.daemon_authority
        || request.approval_request.is_some()
        || request.claim_succeeded.is_some()
    {
        GuardAction::RequireReapproval
    } else {
        GuardAction::Review
    };
    if effective.severity() < floor.severity() {
        floor
    } else {
        effective
    }
}

pub(super) fn update_once(
    row: &Map<String, Value>,
    approval: Option<&Value>,
    request: &super::PackagePolicyResolveRequestV1,
    waited: bool,
) -> bool {
    if !text_is(row, "artifact_id", &request.artifact_id)
        || !text_is(row, "artifact_hash", &request.artifact_hash)
        || !text_is(row, "scope", "artifact")
        || non_empty_text(row, "expires_at")
            .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
            .is_none_or(|expiry| expiry <= chrono::Utc::now())
    {
        return false;
    }
    let fresh = is_fresh_artifact_approval(row, approval);
    // A signed CLI policy_decisions row has no request-id column. Only
    // that local format can be claimed without a separate request record.
    if !row.contains_key("request_id") && approval.is_none() {
        return fresh
            && request.harness == LOCAL_HARNESS
            && !row.contains_key("approval_id")
            && !row.contains_key("authority_kind")
            && text_is(row, "integrity_status", "valid");
    }
    let Some(id) = non_empty_text(row, "request_id").filter(|s| s.trim() == *s) else {
        return false;
    };
    (waited || fresh)
        && approval.and_then(Value::as_object).is_some_and(|grant| {
            text_is(grant, "request_id", id)
                && text_is(grant, "artifact_type", "package_request")
                && text_is(grant, "status", "resolved")
                && text_is(grant, "resolution_action", "allow")
                && text_is(grant, "resolution_scope", "artifact")
                && text_is(grant, "artifact_id", &request.artifact_id)
                && text_is(grant, "artifact_hash", &request.artifact_hash)
        })
}
