//! Shared synthetic package-policy store and evaluator seams.

use super::*;

/// One lookup the store answered: harness, artifact id, artifact hash and the
/// workspace identity it was probed with.
pub(super) type LookedUpCall = (String, String, Option<String>, String);

/// A store whose lookup returns the one saved row the claim reads, and whose
/// claim answers as the caller asked, recording what it was claimed with.
pub(super) struct SavedApprovalStore {
    pub(super) home: PathBuf,
    pub(super) decision: Option<Value>,
    pub(super) approval_request: Option<Value>,
    pub(super) claim_succeeds: bool,
    pub(super) claimed: RefCell<Vec<(Value, String)>>,
    pub(super) looked_up: RefCell<Vec<LookedUpCall>>,
    pub(super) lookup_error: Option<String>,
    pub(super) events: RefCell<Vec<(String, Value, String)>>,
    pub(super) lookup_calls: RefCell<u32>,
    /// When set, lookups after this 1-based call return a store error.
    pub(super) fail_lookup_after: Option<u32>,
    /// When set, lookups after the first return this row instead.
    pub(super) later_decision: Option<Value>,
    /// How many claims refuse before the store answers `claim_succeeds`.
    pub(super) refused_claims: RefCell<u32>,
    /// When set, each later lookup offers `later_decision` one revision newer
    /// than the lookup before it, as when sibling approvals keep landing.
    pub(super) later_revision_moves: bool,
}

impl SupplyChainStore for SavedApprovalStore {
    fn guard_home(&self) -> &Path {
        &self.home
    }
    fn get_cloud_sync_profile(&self) -> Option<Value> {
        None
    }
    fn get_cloud_workspace_id(&self) -> Option<String> {
        None
    }
    fn get_cached_supply_chain_bundle(&self, _workspace_id: &str) -> Option<Value> {
        None
    }
    fn get_sync_payload(&self, _key: &str) -> Option<Value> {
        None
    }
    fn set_sync_payload(&self, _key: &str, _payload: &Value) {}
    fn list_cached_advisories(&self) -> Vec<Value> {
        Vec::new()
    }
    fn list_managed_installs(&self) -> Vec<Value> {
        Vec::new()
    }
    fn record_latest_guard_connect_sync_result(
        &self,
        _status: &str,
        _milestone: &str,
        _now: &str,
        _reason: Option<&str>,
    ) {
    }
    fn get_approval_request(&self, _request_id: &str) -> Option<Value> {
        self.approval_request.clone()
    }
    fn resolve_policy_decision_lookup(
        &self,
        harness: &str,
        artifact_id: &str,
        artifact_hash: Option<&str>,
        workspace: &str,
        _publisher: Option<&str>,
        _now: &str,
        _consume_one_shot: bool,
    ) -> PolicyDecisionLookup {
        self.looked_up.borrow_mut().push((
            harness.to_string(),
            artifact_id.to_string(),
            artifact_hash.map(str::to_string),
            workspace.to_string(),
        ));
        let call = {
            let mut calls = self.lookup_calls.borrow_mut();
            *calls += 1;
            *calls
        };
        if self.fail_lookup_after.is_some_and(|after| call > after) {
            return PolicyDecisionLookup {
                error: Some("native_policy_decision_lookup_query_failed".to_string()),
                ..PolicyDecisionLookup::default()
            };
        }
        if let Some(code) = &self.lookup_error {
            return PolicyDecisionLookup {
                error: Some(code.clone()),
                ..PolicyDecisionLookup::default()
            };
        }
        // This fixture models deletion only for its explicitly expiring
        // approval-gate artifact row after a successful one-shot claim.
        if self.claim_succeeds
            && !self.claimed.borrow().is_empty()
            && self.decision.as_ref().is_some_and(|decision| {
                decision["source"] == "approval-gate"
                    && decision["scope"] == "artifact"
                    && decision["expires_at"].is_string()
            })
        {
            return PolicyDecisionLookup::default();
        }
        let decision = match &self.later_decision {
            Some(later) if call > 1 && self.later_revision_moves => {
                let mut row = later.clone();
                let base = row["_approval_authority_revision"].as_i64().unwrap_or(0);
                row["_approval_authority_revision"] = json!(base + i64::from(call) - 2);
                Some(row)
            }
            Some(later) if call > 1 => Some(later.clone()),
            _ => self.decision.clone(),
        };
        PolicyDecisionLookup {
            decision,
            ignored_local_integrity: None,
            error: None,
        }
    }
    fn approval_reuse_diagnostic(
        &self,
        _harness: &str,
        _artifact_id: &str,
        _artifact_hash: &str,
        _workspace: &str,
        _publisher: Option<&str>,
        _now: &str,
    ) -> (Option<String>, Option<String>) {
        (None, None)
    }
    fn approval_reuse_claim_disposition(&self, decision: &Value) -> Option<String> {
        Some(
            (if decision["source"] == "approval-gate"
                && decision["scope"] == "artifact"
                && decision["expires_at"].is_string()
            {
                "consumed"
            } else {
                "retained"
            })
            .to_owned(),
        )
    }
    fn claim_approval_reuse_decision(&self, decision: &Value, now: &str) -> bool {
        self.claimed
            .borrow_mut()
            .push((decision.clone(), now.to_string()));
        let mut refused = self.refused_claims.borrow_mut();
        if *refused > 0 {
            *refused -= 1;
            return false;
        }
        self.claim_succeeds
    }
    fn claim_local_once_approval(
        &self,
        _approval_id: &str,
        _claimed_at: &str,
        _expected_decision: &Value,
    ) -> bool {
        false
    }
    fn add_receipt(&self, _receipt: &Value) {}
    fn set_receipt_action_envelope(&self, _receipt_id: &str, _metadata: &Value) {}
    fn add_event(&self, kind: &str, payload: &Value, now: &str) {
        self.events
            .borrow_mut()
            .push((kind.to_string(), payload.clone(), now.to_string()));
    }
}

/// The seams the claim path never reaches for a saved row it can read.
pub(super) struct Seams;

impl PackageEvalApi for Seams {
    fn evaluate_package_request_artifact(
        &self,
        _artifact: &GuardArtifact,
        _store: &dyn SupplyChainStore,
        _workspace_dir: &Path,
        _now: &str,
        _external_archive_network_authorized: bool,
        _retain_external_archive_blob: bool,
    ) -> Result<PackageRequestEvaluation, String> {
        Ok(evaluation())
    }
    fn supply_chain_user_copy(
        &self,
        _title: &str,
        _summary: &str,
        _next_step: Option<&str>,
        _dashboard_url: Option<&str>,
        _harness_message: Option<&str>,
    ) -> Map<String, Value> {
        Map::new()
    }
}

impl PackageIntentParserApi for Seams {
    fn parse_package_intent(
        &self,
        _command: &str,
        _workspace: &Path,
        _environment: &BTreeMap<String, String>,
    ) -> Option<PackageIntent> {
        Some(install_intent())
    }
}

impl RuntimeLaunchIdentityApi for Seams {
    fn build_runtime_launch_identity(
        &self,
        _artifact: &GuardArtifact,
        _command: &[String],
    ) -> Value {
        Value::Null
    }
    fn resolved_runtime_launch_argv(&self, command: &[String]) -> Vec<String> {
        command.to_vec()
    }
    fn runtime_launch_identity_is_reusable(&self, _saved: &Value, _current: &Value) -> bool {
        false
    }
}

impl PathSupportApi for Seams {
    fn resolve_path_within_allowed_roots(
        &self,
        _candidate: &Path,
        _allowed_roots: &[PathBuf],
        _require_exists: bool,
    ) -> Option<PathBuf> {
        None
    }
    fn resolves_within_root(&self, _root: &Path, _candidate: &Path, _require_exists: bool) -> bool {
        false
    }
    fn read_text_within_workspace(
        &self,
        _workspace_dir: &Path,
        _relative_path: &str,
    ) -> Option<String> {
        None
    }
    fn read_bytes_within_workspace(
        &self,
        _workspace_dir: &Path,
        _relative_path: &str,
    ) -> Option<Vec<u8>> {
        None
    }
}

impl ApprovalContextApi for Seams {
    fn parse_approval_context_token(&self, _token: &Value) -> Option<Value> {
        None
    }
    fn approval_context_tokens_validation_reason(
        &self,
        _saved_token: &Value,
        _current_token: &Value,
    ) -> Option<String> {
        None
    }
    fn build_approval_context_token(
        &self,
        _identity: &Value,
        _content: &Value,
        _capabilities: &Value,
        _policy: &Value,
        _sandbox: &Value,
    ) -> String {
        String::new()
    }
    fn saved_allow_context_validation_reason(
        &self,
        _decision: &Value,
        _artifact_hash: &str,
    ) -> Option<String> {
        None
    }
}
