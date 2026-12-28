//! Stored package-policy lookup, retry, and one-shot claim settlement.

use super::*;

/// How many times one package request reads its saved allow's authority.
///
/// Guard settles up to eight Cloud Review jobs at once. Each sibling moves the
/// revision twice, once when its allow is stored and once when its own install
/// claims it, so a request can need two reads per job. Keep this in step with
/// the Python resolver's `_AUTHORITY_READS`.
const PACKAGE_AUTHORITY_READS: u32 = 16;

/// Whether a fresh read offers the refused saved allow at a newer revision.
///
/// Every allow stored or spent moves the shared approval authority revision,
/// and a claim refuses a row read at an older one. When a reviewer approves
/// several requests at once, another request's allow can land between this
/// request reading its saved allow and claiming it. Only then is the claim
/// tried again, with the row read at the new revision. The fresh read repeats
/// the ordinary lookup, so a block saved in between still wins, and a row
/// already spent reads as nothing.
fn package_authority_moved(refused: &Value, fresh: &Value) -> bool {
    let revision = |decision: &Value| {
        decision
            .get("_approval_authority_revision")
            .and_then(Value::as_i64)
    };
    let Some(fresh_revision) = revision(fresh) else {
        return false;
    };
    if revision(refused) == Some(fresh_revision) {
        return false;
    }
    match refused
        .get("approval_id")
        .and_then(Value::as_str)
        .filter(|id| !id.is_empty())
    {
        Some(id) => fresh.get("approval_id").and_then(Value::as_str) == Some(id),
        None => {
            let id = refused.get("decision_id").and_then(Value::as_i64);
            id.is_some() && fresh.get("decision_id").and_then(Value::as_i64) == id
        }
    }
}

/// A saved approval cannot attest to sources the next update will resolve.
pub fn unresolved_blood_update(reasons: Option<&Value>) -> bool {
    reasons.and_then(Value::as_array).is_some_and(|items| {
        crate::supply_chain_package_eval::blood_update_reasons_require_fresh_approval(items)
    })
}

/// Result of `_resolve_stored_package_policy_override`.
#[allow(dead_code)]
pub(super) struct StoredPackagePolicyResolution {
    pub(super) evaluation: PackageRequestEvaluation,
    pub(super) claim_disposition: Option<String>,
    pub(super) lookup_error: Option<String>,
}

/// `_resolve_stored_package_policy_override` — attempt to claim a saved
/// approval; on success the evaluation carries the saved-package-approval
/// evidence. On failure the evaluation is unchanged.
#[allow(clippy::too_many_arguments)]
pub(super) fn resolve_stored_package_policy_override(
    evaluation: &PackageRequestEvaluation,
    store: &dyn SupplyChainStore,
    artifact: &GuardArtifact,
    artifact_hash: &str,
    workspace_dir: &Path,
    now: &str,
    execution_context: Option<&PackageExecutionContext>,
    current_action: Option<&Value>,
    claim_saved_approval: bool,
    _intent_parser: &dyn PackageIntentParserApi,
    eval_api: &dyn PackageEvalApi,
    paths_api: &dyn PathSupportApi,
    approval_context_api: &dyn ApprovalContextApi,
) -> StoredPackagePolicyResolution {
    let blood_fresh_only = crate::supply_chain_package_eval::blood_update_intent(artifact)
        || crate::supply_chain_package_eval::blood_update_requires_fresh_approval(
            &evaluation.value,
        );
    let restricted = blood_fresh_only.then(|| {
        let mut actions = vec![
            json!(evaluation.policy_action()),
            json!("require-reapproval"),
        ];
        if let Some(action) = current_action {
            actions.push(action.clone());
        }
        let action = most_restrictive_guard_action(&actions, GuardAction::Block);
        PackageRequestEvaluation::new(Value::Object(
            ppo::package_evaluation_with_current_policy_action(
                eval_api,
                evaluation.value.as_object().map_or(&*EMPTY_MAP, |m| m),
                action,
            ),
        ))
    });
    let evaluation = restricted.as_ref().unwrap_or(evaluation);
    let unchanged = || StoredPackagePolicyResolution {
        evaluation: evaluation.clone(),
        claim_disposition: None,
        lookup_error: None,
    };
    if blood_fresh_only
        && matches!(
            evaluation.policy_action().as_deref(),
            Some("block" | "sandbox-required")
        )
    {
        return unchanged();
    }
    // `native_package_policy_resolve._hydrate` — probe the workspace
    // identities a package-policy lookup may answer for, in order, and take
    // the first saved decision. The only valid identity is the runtime
    // workspace scope token, never the workspace path itself.
    let workspaces = package_policy_workspace_candidates(
        artifact,
        artifact_hash,
        workspace_dir,
        execution_context,
        paths_api,
    );
    let mut refused: Option<Value> = None;
    let mut reads = 0;
    let (did, disposition) = loop {
        reads += 1;
        let mut saved_decision: Option<Value> = None;
        for workspace in &workspaces {
            let lookup = store.resolve_policy_decision_lookup(
                &artifact.harness,
                artifact.artifact_id.as_str(),
                Some(artifact_hash),
                workspace,
                artifact.publisher.as_deref(),
                now,
                false,
            );
            if let Some(code) = lookup.error.as_deref() {
                // A store failure is not an empty lookup. The review verdict
                // stands. The event is written when the store can take it; the
                // code is also returned, because this same store may be unable
                // to record the event.
                store.add_event(
                    "package_policy_lookup_failed",
                    &json!({ "code": code }),
                    now,
                );
                return StoredPackagePolicyResolution {
                    evaluation: evaluation.clone(),
                    claim_disposition: None,
                    lookup_error: Some(code.to_string()),
                };
            }
            // A row whose local integrity did not verify stops the probe: Python
            // hands that case to the daemon authority, which this lane has no seam
            // for, so the review verdict stands rather than a row being reused on
            // unverified integrity.
            if lookup.ignored_local_integrity.is_some() {
                return unchanged();
            }
            if lookup.decision.is_some() {
                saved_decision = lookup.decision;
                break;
            }
        }
        let Some(saved) = saved_decision else {
            return unchanged();
        };
        // A refused claim reads the facts again only when the same row is still
        // offered at a newer authority revision; see `package_authority_moved`.
        if let Some(previous) = refused.as_ref() {
            if !package_authority_moved(previous, &saved) {
                return unchanged();
            }
        }
        if !claim_saved_approval {
            return unchanged();
        }
        // Attempt to claim the saved approval — verify artifact-hash match and
        // freshness via the approval_context seam.
        let decision_id = saved.get("decision_id").and_then(Value::as_i64);
        let Some(did) = decision_id else {
            return unchanged();
        };
        // Only a saved allow is reused. A row recording any other action is read
        // by the saved-policy lanes that own it, never claimed as an approval.
        if saved.get("action").and_then(Value::as_str) != Some("allow") {
            return unchanged();
        }
        let saved_hash = saved.get("artifact_hash").and_then(Value::as_str);
        if saved_hash != Some(artifact_hash) {
            return unchanged();
        }
        // Check freshness — expiry, approval-context token, etc.
        if approval_context_api
            .approval_context_tokens_validation_reason(
                saved.get("artifact_hash").unwrap_or(&Value::Null),
                &Value::String(artifact_hash.to_string()),
            )
            .is_some()
        {
            return unchanged();
        }
        // The disposition the row reports is the store's, and only the two values
        // the caller's vocabulary carries: a single-use row reads as `consumed`,
        // a durable one as `retained`.
        let disposition = match store.approval_reuse_claim_disposition(&saved).as_deref() {
            Some(value @ ("consumed" | "retained")) => Some(value.to_owned()),
            _ => None,
        };
        // This older direct route can prove only an exact expiring artifact
        // approval consumed by its ordinary claim, not a retained package row.
        if blood_fresh_only
            && (disposition.as_deref() != Some("consumed")
                || saved.get("source").and_then(Value::as_str) != Some("approval-gate")
                || saved.get("scope").and_then(Value::as_str) != Some("artifact")
                || saved.get("artifact_id").and_then(Value::as_str)
                    != Some(artifact.artifact_id.as_str())
                || !saved
                    .get("expires_at")
                    .and_then(Value::as_str)
                    .filter(|value| {
                        value.trim() == *value
                            && value.as_bytes().get(10) == Some(&b'T')
                            && value.as_bytes().get(16) == Some(&b':')
                            && (value.ends_with('Z')
                                || value
                                    .as_bytes()
                                    .get(value.len().saturating_sub(6))
                                    .is_some_and(|marker| matches!(marker, b'+' | b'-')))
                    })
                    .and_then(parse_timestamp)
                    .is_some_and(|expiry| expiry > Timestamp::now_utc()))
        {
            return unchanged();
        }
        if blood_fresh_only {
            let request_bound = match saved.get("request_id") {
                None => {
                    saved["harness"] == LOCAL_SUPPLY_CHAIN_HARNESS
                        && saved["integrity_status"] == "valid"
                        && saved.get("approval_id").is_none()
                        && saved.get("authority_kind").is_none()
                        && artifact.artifact_id.starts_with(&format!(
                            "{LOCAL_SUPPLY_CHAIN_HARNESS}:project:package-request:"
                        ))
                }
                Some(Value::String(id)) if !id.is_empty() && id.trim() == id => {
                    store.get_approval_request(id).is_some_and(|grant| {
                        grant["request_id"].as_str() == Some(id.as_str())
                            && grant["artifact_type"] == "package_request"
                            && grant["status"] == "resolved"
                            && grant["resolution_action"] == "allow"
                            && grant["resolution_scope"] == "artifact"
                            && grant["artifact_id"].as_str() == Some(artifact.artifact_id.as_str())
                            && grant["artifact_hash"].as_str() == Some(artifact_hash)
                    })
                }
                _ => false,
            };
            if !request_bound {
                return unchanged();
            }
        }
        // The store claims the row before the evaluation reports the approval
        // (`_run_claim`, kind `store`). A refused claim — another caller took the
        // single-use row, or the row no longer stands — leaves the review verdict
        // the package lane settled, so an unclaimed row is never read as approved.
        if store.claim_approval_reuse_decision(&saved, now) {
            break (did, disposition);
        }
        if reads >= PACKAGE_AUTHORITY_READS {
            return unchanged();
        }
        refused = Some(saved);
    };
    // Apply the saved approval — rewrite decision fields.
    let claimed = evaluation.with_fields(&[
        ("decision", json!("allow")),
        ("policy_action", json!("allow")),
        ("saved_approval_applied", Value::Bool(true)),
        ("saved_approval_decision_id", json!(did)),
    ]);
    StoredPackagePolicyResolution {
        evaluation: claimed,
        claim_disposition: disposition,
        lookup_error: None,
    }
}

/// A stored package-policy override. `lookup_error` is set when the lookup
/// could not run; `evaluation` is then the review verdict unchanged.
pub struct AppliedStoredPackagePolicy {
    pub evaluation: PackageRequestEvaluation,
    pub lookup_error: Option<String>,
}

/// `_apply_stored_package_policy_override` — claim the saved approval when the
/// content hash still matches; returns the possibly-updated evaluation.
#[allow(clippy::too_many_arguments)]
pub fn apply_stored_package_policy_override(
    evaluation: &PackageRequestEvaluation,
    store: &dyn SupplyChainStore,
    artifact: &GuardArtifact,
    artifact_hash: &str,
    workspace_dir: &Path,
    now: &str,
    execution_context: Option<&PackageExecutionContext>,
    current_action: Option<&Value>,
    claim_saved_approval: bool,
    intent_parser: &dyn PackageIntentParserApi,
    eval_api: &dyn PackageEvalApi,
    paths_api: &dyn PathSupportApi,
    approval_context_api: &dyn ApprovalContextApi,
) -> AppliedStoredPackagePolicy {
    // This standalone compatibility operation does not own the newer
    // consuming/revalidated Blood execution path. It must not spend a row.
    let claim_saved_approval = claim_saved_approval
        && !crate::supply_chain_package_eval::blood_update_intent(artifact)
        && !crate::supply_chain_package_eval::blood_update_requires_fresh_approval(
            &evaluation.value,
        );
    let resolved = resolve_stored_package_policy_override(
        evaluation,
        store,
        artifact,
        artifact_hash,
        workspace_dir,
        now,
        execution_context,
        current_action,
        claim_saved_approval,
        intent_parser,
        eval_api,
        paths_api,
        approval_context_api,
    );
    AppliedStoredPackagePolicy {
        evaluation: resolved.evaluation,
        lookup_error: resolved.lookup_error,
    }
}
