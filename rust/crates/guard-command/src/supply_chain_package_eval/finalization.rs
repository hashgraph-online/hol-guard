use super::*;

/// A proof of an already-rendered UV hint, not a new source or policy verdict.
/// Only the finalizer can mint one after its raw copy checks accept.
#[derive(Debug, Clone)]
pub(super) struct UvCopyWitness {
    command: String,
    request_digest: String,
    result_digest: String,
}

impl UvCopyWitness {
    fn request_digest(manager: &str, command: &str) -> Option<String> {
        if manager != "uv" {
            return None;
        }
        let material = serde_json::to_vec(&(manager, command)).ok()?;
        Some(stable_digest_hex(&material))
    }

    fn result_digest(result: &PackageEvalResult) -> Option<String> {
        // Bind the entire enriched selected package, including its reasons
        // and decision. Unrelated packages may be re-resolved independently.
        Self::result_digest_for_primary(result, result.packages.first()?)
    }

    fn result_digest_for_primary(
        result: &PackageEvalResult,
        primary: &Map<String, Value>,
    ) -> Option<String> {
        if primary.get("ecosystem").and_then(Value::as_str) != Some("pypi") {
            return None;
        }
        let material = serde_json::to_vec(&serde_json::json!({
            "package": primary,
            "intent": result.package_intent_hash,
            "workspace": result.workspace_fingerprint,
            "decision": result.decision,
            "policyAction": result.policy_action,
            "policyVersion": result.policy_version,
            "bundleVersion": result.bundle_version,
            "matchedRule": result.matched_rule_id,
            "exception": result.exception_id,
            "enforcement": result.enforcement,
        }))
        .ok()?;
        Some(stable_digest_hex(&material))
    }

    fn capture(
        result: &PackageEvalResult,
        context: &Map<String, Value>,
        command: &str,
    ) -> Option<Box<Self>> {
        let primary = result.packages.first()?;
        let field =
            |key| optional_string(primary.get(key)).or_else(|| optional_string(context.get(key)));
        if result.user_copy.next_step.as_deref() != Some(command) {
            return None;
        }
        Some(Box::new(Self {
            command: command.to_owned(),
            request_digest: Self::request_digest(
                &field("packageManager")?,
                &field("redactedCommand")?,
            )?,
            result_digest: Self::result_digest(result)?,
        }))
    }

    /// The canonical local transport fallback constructor emits this shape.
    /// The caller must additionally know the reason came from that constructor,
    /// not a projected Cloud response that happens to look the same.
    pub(super) fn local_fallback_reason(reason: &Map<String, Value>) -> bool {
        reason.len() == 4
            && matches!(
                reason.get("code").and_then(Value::as_str),
                Some(
                    "cloud_auth_error"
                        | "cloud_http_error"
                        | "cloud_timeout"
                        | "cloud_validation_error"
                )
            )
            && reason.get("message").is_some_and(Value::is_string)
            && reason.get("severity").and_then(Value::as_str) == Some("unknown")
            && reason.get("source").and_then(Value::as_str) == Some("guard-cloud")
    }

    pub(super) fn matches_result(&self, result: &PackageEvalResult) -> bool {
        result.user_copy.next_step.as_deref() == Some(self.command.as_str())
            && Self::result_digest(result).as_deref() == Some(self.result_digest.as_str())
    }

    /// Compute the expected post-append binding before the known transport
    /// fallback helper mutates the evaluation. Only the exact same primary
    /// with one additional canonical reason can keep this proof.
    pub(super) fn appended_fallback(
        result: &PackageEvalResult,
        reason: &Map<String, Value>,
    ) -> Option<Box<Self>> {
        let old = result.uv_copy_witness.as_ref()?;
        if !old.matches_result(result) || !Self::local_fallback_reason(reason) {
            return None;
        }
        let mut primary = result.packages.first()?.clone();
        primary
            .get_mut("reasons")?
            .as_array_mut()?
            .push(Value::Object(reason.clone()));
        let mut updated = old.clone();
        updated.result_digest = Self::result_digest_for_primary(result, &primary)?;
        Some(updated)
    }

    /// The raw Cloud facts are no longer available at a rebuild. Only reuse
    /// the original command if the current request and deciding result still
    /// match the locally minted proof. Never recreate it from next_step text.
    pub(super) fn retained(
        result: &PackageEvalResult,
        artifact: &GuardArtifact,
        decision: &str,
    ) -> Option<Box<Self>> {
        let witness = result.uv_copy_witness.as_ref()?;
        let context = super::package_copy::request_fix_context(artifact);
        let manager = optional_string(context.get("packageManager"))?;
        let command = optional_string(context.get("redactedCommand"))?;
        if decision != result.decision
            || artifact.artifact_id.rsplit(':').next()? != result.package_intent_hash
            || Self::request_digest(&manager, &command)? != witness.request_digest
            || !witness.matches_result(result)
        {
            return None;
        }
        Some(witness.clone())
    }

    fn command(&self) -> &str {
        &self.command
    }
}

/// `_finalize_evaluation` (:972-1089).
// supply_chain_package_eval.py:972-1089
pub(super) fn finalize_evaluation(
    deps: &SupplyChainEvalDeps<'_>,
    draft: &EvaluationDraft,
    package_intent_hash: &str,
    workspace_fingerprint: Option<&str>,
) -> PackageEvalResult {
    finalize_evaluation_with_uv_copy(
        deps,
        draft,
        package_intent_hash,
        workspace_fingerprint,
        None,
        false,
    )
}

/// The reason from a deferred Cloud result is not raw copy provenance.
pub(super) fn finalize_evaluation_for_fallback(
    deps: &SupplyChainEvalDeps<'_>,
    draft: &EvaluationDraft,
    package_intent_hash: &str,
    workspace_fingerprint: Option<&str>,
    reason: Option<&Map<String, Value>>,
    locally_generated: bool,
) -> PackageEvalResult {
    let suppress_uv_copy = fallback_suppresses_uv_copy(reason, locally_generated);
    finalize_evaluation_with_uv_copy(
        deps,
        draft,
        package_intent_hash,
        workspace_fingerprint,
        None,
        suppress_uv_copy,
    )
}

fn fallback_suppresses_uv_copy(
    reason: Option<&Map<String, Value>>,
    locally_generated: bool,
) -> bool {
    reason.is_some_and(|reason| !locally_generated || !UvCopyWitness::local_fallback_reason(reason))
}

/// A rebuild may carry an exact previously minted UV copy witness. No other
/// path can provide a retained hint.
pub(super) fn finalize_evaluation_with_uv_copy(
    deps: &SupplyChainEvalDeps<'_>,
    draft: &EvaluationDraft,
    package_intent_hash: &str,
    workspace_fingerprint: Option<&str>,
    retained_uv_copy: Option<Box<UvCopyWitness>>,
    suppress_uv_copy: bool,
) -> PackageEvalResult {
    let packages: Vec<Map<String, Value>> =
        draft.packages.iter().map(with_support_metadata).collect();
    let primary_package: Map<String, Value> = packages.first().cloned().unwrap_or_default();
    let package_display = package_display_name(&primary_package);
    let requested_version = optional_string(primary_package.get("requestedVersion"))
        .or_else(|| optional_string(primary_package.get("resolvedVersion")));
    let package_ref = match &requested_version {
        Some(v) => format!("{package_display}@{v}"),
        None => package_display.clone(),
    };
    let prefix = match draft.decision.as_str() {
        "block" => "HOL Guard blocked",
        "ask" => "HOL Guard paused",
        "warn" => "HOL Guard found risk signals for",
        _ => "HOL Guard recorded",
    };
    let risk_summary = match draft.decision.as_str() {
        "block" => format!("{prefix} `{package_ref}` before install."),
        "ask" => format!("{prefix} `{package_ref}` for review before install."),
        "warn" => format!("{prefix} `{package_ref}` before install."),
        "monitor" => format!("{prefix} `{package_ref}` for continued monitoring."),
        _ => format!("{prefix} `{package_ref}` as trusted by policy."),
    };
    let primary_reason = if packages.len() == 1
        && primary_package.get("ecosystem").and_then(Value::as_str) == Some("blood")
    {
        crate::blood_releases::display_reason(&draft.reasons)
    } else {
        draft.reasons.first()
    };
    let mut reason_message = primary_reason.and_then(|r| optional_string(r.get("message")));
    let mut reason_code = primary_reason.and_then(|r| optional_string(r.get("code")));
    let mut risk_summary = risk_summary;
    if reason_code.as_deref() == Some("installed_release_reinstall") && draft.decision != "allow" {
        if let Some(restrictive_reason) = draft.reasons.iter().find(|r| {
            optional_string(r.get("code"))
                .map(|c| c != "installed_release_reinstall")
                .unwrap_or(false)
        }) {
            reason_message = optional_string(restrictive_reason.get("message"));
            reason_code = optional_string(restrictive_reason.get("code"));
        }
    }
    if draft.decision == "block"
        && crate::blood_releases::refresh_block_reason(&primary_package, &draft.reasons)
    {
        reason_message = Some(crate::blood_releases::POLICY_REFRESH_MESSAGE.into());
        reason_code = Some(crate::blood_releases::POLICY_UNAVAILABLE.into());
    }
    if matches!(draft.decision.as_str(), "ask" | "block")
        && packages.len() == 1
        && primary_package.get("ecosystem").and_then(Value::as_str) == Some("blood")
    {
        reason_message = crate::blood_releases::checksum_message(&draft.reasons, reason_message);
    }
    let policy_action =
        if draft.decision == "ask" && reason_code.as_deref() == Some("external_tarball_source") {
            GuardAction::Review
        } else {
            decision_to_guard_action_variant(&normalize_bundle_action(&draft.decision))
        };
    let source_risk_summaries: HashMap<&str, &str> = HashMap::from([
        (
            "insecure_source_url",
            "from insecure HTTP source before install",
        ),
        (
            "external_tarball_source",
            "from external tarball source before install",
        ),
        (
            "git_dependency_source",
            "from git dependency source before install",
        ),
    ]);
    if let Some(code) = &reason_code {
        if let Some(summary) = source_risk_summaries.get(code.as_str()) {
            if reason_message.is_some() {
                risk_summary = format!("{prefix} `{package_ref}` {summary}.");
            }
        }
    }
    if reason_code.as_deref() == Some("installed_release_reinstall") && draft.decision == "allow" {
        risk_summary = format!(
            "HOL Guard allowed `{package_ref}` because it reinstalls the release already running on this device."
        );
    }
    let manager = optional_string(primary_package.get("packageManager"))
        .or_else(|| optional_string(draft.fix_context.get("packageManager")));
    let uv_copy_allowed = manager.as_deref() == Some("uv")
        && !suppress_uv_copy
        && super::package_copy::uv_copy_draft_reasons_are_ordinary(draft);
    let retained_uv_copy = retained_uv_copy.filter(|_| uv_copy_allowed);
    let fix_command = if manager.as_deref() == Some("uv") && !uv_copy_allowed {
        None
    } else if let Some(witness) = &retained_uv_copy {
        Some(witness.command().to_owned())
    } else {
        fix_command_in(&draft.fix_context, &primary_package)
    };
    let title = match draft.decision.as_str() {
        "block" => "Critical install blocked",
        "ask" => "Review required",
        "warn" => "Proceed with caution",
        "monitor" => "Monitoring this package",
        _ => "Allowed by policy",
    }
    .to_string();
    let mut summary = reason_message
        .clone()
        .unwrap_or_else(|| match draft.decision.as_str() {
            "block" => format!("{package_display} needs a safer version before you continue."),
            "ask" => format!("{package_display} needs a human review before Guard allows it."),
            "warn" => {
                format!("Guard found risk signals for {package_display}. Proceed with caution.")
            }
            "monitor" => {
                "Guard recorded the package intent and will keep watching for new intelligence."
                    .to_string()
            }
            _ => "Guard matched a scoped allow rule for this package request.".to_string(),
        });
    let others_joined = also_flagged(&draft.packages).join(", ");
    if !others_joined.is_empty() {
        summary = format!("{summary} Also flagged: {others_joined}.");
    }
    let mut harness_parts = vec![risk_summary.clone()];
    if let Some(msg) = &reason_message {
        harness_parts.push(format!("Reason: {}", ensure_terminal_punctuation(msg)));
    }
    if let Some(cmd) = &fix_command {
        harness_parts.push(format!("Fix: install `{cmd}` or choose a team exception."));
    }
    let user_copy = normalize_package_user_copy(
        &SupplyChainUserCopy {
            title,
            summary,
            next_step: fix_command.clone(),
            dashboard_url: None,
            harness_message: harness_parts.join(" "),
        },
        policy_action,
    );
    // An id is derived from the package as it is sent, support metadata and
    // all, because an ecosystem Guard cannot name canonically falls back to a
    // digest of the whole entry. Deriving it from the draft instead would name
    // a package that never left the resident.
    let evidence_ids: Vec<String> = packages
        .iter()
        .filter(|p| should_record_package(p, &draft.decision))
        .map(|p| evidence_id(deps.identity, package_intent_hash, p))
        .collect();
    let mut result = PackageEvalResult {
        decision: draft.decision.clone(),
        policy_action: policy_action.as_str().to_string(),
        enforcement: draft.enforcement.clone(),
        entitlement_state: draft.entitlement_state.clone(),
        cache_status: draft.cache_status.clone(),
        package_intent_hash: package_intent_hash.to_string(),
        policy_version: draft.policy_version.clone(),
        bundle_version: draft.bundle_version.clone(),
        workspace_fingerprint: workspace_fingerprint.map(str::to_string),
        reasons: draft.reasons.clone(),
        packages,
        risk_summary,
        user_copy,
        matched_rule_id: draft.matched_rule_id.clone(),
        exception_id: draft.exception_id.clone(),
        refresh_required: draft.refresh_required,
        record_monitor_evidence: draft.record_monitor_evidence,
        evidence_ids,
        external_archive_downloads: draft
            .external_archive_downloads
            .iter()
            .map(|d| {
                let mut m = Map::new();
                m.insert("sha256".to_string(), Value::String(d.sha256.clone()));
                m.insert("size".to_string(), Value::Number(d.size.into()));
                m.insert(
                    "source_url".to_string(),
                    Value::String(d.source_url.clone()),
                );
                m.insert("final_url".to_string(), Value::String(d.final_url.clone()));
                m
            })
            .collect(),
        external_archive_source_hashes: draft.external_archive_source_hashes.clone(),
        uv_copy_witness: None,
    };
    if uv_copy_allowed {
        result.uv_copy_witness = retained_uv_copy.or_else(|| {
            UvCopyWitness::capture(&result, &draft.fix_context, fix_command.as_deref()?)
        });
    }
    result
}

/// `finalize_evaluation` as a method on `EvaluationDraft` for ergonomic
/// parity with the Python `_EvaluationDraft` → `PackageRequestEvaluation`
/// conversion.
// supply_chain_package_eval.py:972-1089
impl EvaluationDraft {
    /// `_finalize_evaluation` (:972-1089) — promote this draft into the final
    /// `PackageRequestEvaluation` using the same logic as the Python helper.
    pub fn finalize(
        &self,
        deps: &SupplyChainEvalDeps<'_>,
        package_intent_hash: &str,
        workspace_fingerprint: Option<&str>,
    ) -> PackageEvalResult {
        finalize_evaluation(deps, self, package_intent_hash, workspace_fingerprint)
    }
}

#[cfg(test)]
#[path = "uv_copy_witness_tests.rs"]
mod uv_copy_witness_tests;
