//! Direct-tail synthetic consumption/revalidation of unresolved Blood review.

use super::*;

fn blood_intent() -> PackageIntent {
    let mut intent = install_intent();
    intent.package_manager = "blood".into();
    intent.intent_kind = "sync".into();
    intent.command_tokens = ["blood", "pkg", "update", "csv"]
        .map(str::to_owned)
        .to_vec();
    intent.redacted_command = intent.command_tokens.join(" ");
    intent.notes = vec!["blood pkg update".into()];
    intent.targets[0].ecosystem = "blood".into();
    intent.targets[0].package_name = Some("csv".into());
    intent.targets[0].raw_spec = "csv".into();
    intent
}

struct BloodSeams {
    action: &'static str,
}

impl PackageIntentParserApi for BloodSeams {
    fn parse_package_intent(
        &self,
        _command: &str,
        _workspace: &Path,
        _environment: &BTreeMap<String, String>,
    ) -> Option<PackageIntent> {
        Some(blood_intent())
    }
}

impl PackageEvalApi for BloodSeams {
    fn evaluate_package_request_artifact(
        &self,
        _artifact: &GuardArtifact,
        _store: &dyn SupplyChainStore,
        _workspace_dir: &Path,
        _now: &str,
        _external_archive_network_authorized: bool,
        _retain_external_archive_blob: bool,
    ) -> Result<PackageRequestEvaluation, String> {
        Ok(PackageRequestEvaluation::new(json!({
            "decision": if self.action == "block" { "block" } else { "ask" },
            "policy_action": self.action,
            "packages": [{"name": "csv", "ecosystem": "blood"}],
            "reasons": [{"code": "blood_update_resolution"}]
        })))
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

impl ApprovalContextApi for BloodSeams {
    fn parse_approval_context_token(&self, token: &Value) -> Option<Value> {
        // Equality-only synthetic seam models a verified token for this test.
        token.as_str().map(|_| json!({"synthetic_context": true}))
    }
    fn approval_context_tokens_validation_reason(
        &self,
        saved: &Value,
        current: &Value,
    ) -> Option<String> {
        (saved != current).then(|| "approval_reuse_identity_changed".to_owned())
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
        decision: &Value,
        artifact_hash: &str,
    ) -> Option<String> {
        self.approval_context_tokens_validation_reason(
            &decision["artifact_hash"],
            &json!(artifact_hash),
        )
    }
}

#[test]
fn blood_direct_tail_honors_only_the_consumed_exact_synthetic_claim() {
    for (changed, action, request_case, expected, expected_claims) in [
        (false, "require-reapproval", "local", "allow", 1),
        (true, "require-reapproval", "local", "require-reapproval", 0),
        (false, "block", "local", "block", 1),
        (false, "require-reapproval", "bound", "allow", 1),
        (
            false,
            "require-reapproval",
            "missing",
            "require-reapproval",
            0,
        ),
        (
            false,
            "require-reapproval",
            "wrong",
            "require-reapproval",
            0,
        ),
        (
            false,
            "require-reapproval",
            "malformed",
            "require-reapproval",
            0,
        ),
        (
            false,
            "require-reapproval",
            "unsigned",
            "require-reapproval",
            0,
        ),
        (
            false,
            "require-reapproval",
            "expired",
            "require-reapproval",
            0,
        ),
        (
            false,
            "require-reapproval",
            "invalid_expiry",
            "require-reapproval",
            0,
        ),
        (false, "require-reapproval", "null", "require-reapproval", 0),
    ] {
        let home = std::env::temp_dir().join(format!(
            "hol-guard-blood-claim-{}-{}",
            std::process::id(),
            crate::unique_nanos::unique_nanos()
        ));
        std::fs::create_dir_all(home.join("package-shims").join("bin")).unwrap();
        let workspace = home.join("proj");
        std::fs::create_dir_all(&workspace).unwrap();
        let intent = blood_intent();
        let built = build_package_request_artifact(
            LOCAL_SUPPLY_CHAIN_HARNESS,
            &intent,
            "hol-guard.toml",
            "project",
        );
        // This legacy fixture uses its actual deterministic rebuilt hash and
        // an equality-only context seam; it is not the resident token parser.
        let hash = if changed {
            "synthetic-different".to_owned()
        } else {
            crate::local_supply_chain::stable_digest_hex(
                format!("{}:{}", built.artifact_id, built.name).as_bytes(),
            )
        };
        let mut row = json!({
            "decision_id": 7, "action": "allow", "artifact_hash": hash,
            "artifact_id": built.artifact_id, "source": "approval-gate",
            "scope": "artifact", "expires_at": "2099-01-02T00:00:00Z",
            "harness": LOCAL_SUPPLY_CHAIN_HARNESS, "integrity_status": "valid",
        });
        match request_case {
            "bound" | "missing" | "wrong" => row["request_id"] = json!("req-1"),
            "malformed" => row["request_id"] = json!(42),
            "null" => row["request_id"] = Value::Null,
            "unsigned" => row["integrity_status"] = json!("missing_integrity"),
            "expired" => row["expires_at"] = json!("2000-01-01T00:00:00Z"),
            "invalid_expiry" => row["expires_at"] = json!("2099-01-01"),
            _ => {}
        }
        let approval_request = match request_case {
            "bound" | "wrong" => Some(json!({
                "request_id": if request_case == "bound" { "req-1" } else { "wrong" },
                "artifact_type": "package_request", "status": "resolved",
                "resolution_scope": "artifact", "resolution_action": "allow",
                "artifact_id": built.artifact_id, "artifact_hash": hash,
            })),
            _ => None,
        };
        let store = SavedApprovalStore {
            home: home.clone(),
            decision: Some(row),
            approval_request,
            claim_succeeds: true,
            claimed: RefCell::new(Vec::new()),
            looked_up: RefCell::new(Vec::new()),
            lookup_error: None,
            events: RefCell::new(Vec::new()),
            lookup_calls: RefCell::new(0),
            fail_lookup_after: None,
            later_decision: None,
            refused_claims: RefCell::new(0),
            later_revision_moves: false,
        };
        let initial_eval = PackageRequestEvaluation::new(json!({
            "decision": "ask", "policy_action": "require-reapproval",
            "packages": [{"name": "csv", "ecosystem": "blood"}],
            "reasons": [{"code": "blood_update_resolution"}]
        }));
        let initial = PackageProtectAuthority {
            intent: intent.clone(),
            artifact: built,
            evaluation: initial_eval.clone(),
            current_action: Some(json!("require-reapproval")),
            execution_context: PackageExecutionContext {
                digest: "d".repeat(64),
                portable: false,
                components: Vec::new(),
                non_portable_reason: None,
            },
            artifact_hash: hash,
            launch_identity: Value::Null,
            launch_cwd: workspace.clone(),
            launch_environment: BTreeMap::new(),
            additional_current_action: None,
            additional_policy_context: None,
            observe_mode: false,
            invoking_harness: LOCAL_SUPPLY_CHAIN_HARNESS.to_owned(),
        };
        let blood = BloodSeams { action };
        let seams = Seams;
        let bind = |_home: Option<&Path>| {};
        let (_authority, resolved) = final_package_protect_authority(
            initial,
            &initial_eval,
            true,
            &intent.command_tokens,
            &store,
            &workspace,
            NOW,
            None,
            None,
            None,
            &blood,
            &blood,
            &seams,
            &bind,
            &seams,
            &blood,
        )
        .expect("the direct tail runs");
        assert_eq!(store.claimed.borrow().len(), expected_claims);
        assert_eq!(resolved.policy_action().as_deref(), Some(expected));
        let _ = std::fs::remove_dir_all(&home);
    }
}
