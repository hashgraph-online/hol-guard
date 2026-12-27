use super::*;
use serde_json::json;

const FIX: &str = "uv pip install example==2.0";

fn object(value: Value) -> Map<String, Value> {
    value.as_object().unwrap().clone()
}

fn artifact(command: &str, workspace: &Path) -> GuardArtifact {
    let environment = BTreeMap::new();
    let intent = crate::package_intent_parser::parse_package_intent(
        command,
        Some(workspace),
        Some(workspace),
        None,
        Some(&environment),
    )
    .expect("synthetic UV intent");
    crate::package_intent_common::build_package_request_artifact("codex", &intent, "", "workspace")
}

fn witnessed(artifact: &GuardArtifact) -> PackageEvalResult {
    let mut result = PackageEvalResult {
        decision: "block".into(),
        policy_action: "block".into(),
        enforcement: "offline_cached".into(),
        package_intent_hash: artifact.artifact_id.rsplit(':').next().unwrap().into(),
        policy_version: "policy-1".into(),
        bundle_version: Some("bundle-1".into()),
        workspace_fingerprint: Some("workspace-1".into()),
        matched_rule_id: Some("block-example".into()),
        packages: vec![
            object(json!({
                "ecosystem": "pypi",
                "name": "example",
                "decision": "block",
                "recommendedFixVersion": "2.0",
                "direct": true,
                "reasons": [{"code": "known_advisory"}]
            })),
            object(json!({"ecosystem": "pypi", "name": "other", "decision": "allow"})),
        ],
        user_copy: SupplyChainUserCopy {
            next_step: Some(FIX.into()),
            ..Default::default()
        },
        ..Default::default()
    };
    let context = super::super::package_copy::request_fix_context(artifact);
    result.uv_copy_witness = UvCopyWitness::capture(&result, &context, FIX);
    assert!(result.uv_copy_witness.is_some());
    result
}

#[test]
fn only_the_same_selected_package_request_and_rule_state_can_reuse_a_witness() {
    let workspace = tempfile::tempdir().unwrap();
    let original = artifact("uv pip install example", workspace.path());
    let result = witnessed(&original);
    let retain = |result: &PackageEvalResult| UvCopyWitness::retained(result, &original, "block");
    assert_eq!(retain(&result).unwrap().command(), FIX);

    let mut unrelated = result.clone();
    unrelated.packages[1].insert("decision".into(), json!("ask"));
    assert_eq!(retain(&unrelated).unwrap().command(), FIX);

    let mutations: [fn(&mut PackageEvalResult); 11] = [
        |r| {
            r.packages.swap(0, 1);
        },
        |r| {
            r.packages[0].insert("name".into(), json!("other"));
        },
        |r| {
            r.packages[0].insert("recommendedFixVersion".into(), json!("3.0"));
        },
        |r| {
            r.packages[0].insert("decision".into(), json!("ask"));
        },
        |r| {
            r.packages[0].insert("reasons".into(), json!([{"code": "git_dependency_source"}]));
        },
        |r| {
            r.policy_version = "policy-2".into();
        },
        |r| {
            r.bundle_version = Some("bundle-2".into());
        },
        |r| {
            r.matched_rule_id = Some("new-rule".into());
        },
        |r| {
            r.exception_id = Some("new-exception".into());
        },
        |r| {
            r.workspace_fingerprint = Some("workspace-2".into());
        },
        |r| {
            r.user_copy.next_step = Some("hol-guard connect".into());
        },
    ];
    for mutate in mutations {
        let mut changed = result.clone();
        mutate(&mut changed);
        assert!(retain(&changed).is_none());
    }
    assert!(UvCopyWitness::retained(&result, &original, "ask").is_none());
    let mut wrong_request = original.clone();
    wrong_request.metadata["redacted_command"] = json!("uv add example");
    assert!(UvCopyWitness::retained(&result, &wrong_request, "block").is_none());
    wrong_request = artifact("uv pip install other", workspace.path());
    assert!(UvCopyWitness::retained(&result, &wrong_request, "block").is_none());

    let public = result.to_dict();
    assert!(public.get("uv_copy_witness").is_none());
    let mut cache = result.to_cache_dict().as_object().unwrap().clone();
    cache.insert("uv_copy_witness".into(), json!({"command": FIX}));
    let restored = PackageEvalResult::from_cache_dict(
        &cache,
        &result.package_intent_hash,
        &result.policy_version,
        result.bundle_version.as_deref(),
        result.workspace_fingerprint.as_deref(),
    );
    assert!(restored.uv_copy_witness.is_none());
    assert!(retain(&restored).is_none());
}

#[test]
fn a_transport_reason_can_extend_only_the_exact_locally_minted_proof() {
    let workspace = tempfile::tempdir().unwrap();
    let request = artifact("uv pip install example", workspace.path());
    let result = witnessed(&request);
    let reason = super::super::cloud_fallback_reason(
        "cloud_auth_error",
        "Guard cloud evaluation was not authorized, so Guard used local package intelligence.",
    );
    assert!(!fallback_suppresses_uv_copy(Some(&reason), true));
    // A reason copied from a projected Cloud response can have exactly the
    // same shape; the untrusted origin still suppresses initial UV copy.
    assert!(fallback_suppresses_uv_copy(Some(&reason), false));

    let appended = super::super::fallback_packages::with_additional_reason_result(
        result.clone(),
        reason.clone(),
        true,
    );
    assert_eq!(
        UvCopyWitness::retained(&appended, &request, "block")
            .unwrap()
            .command(),
        FIX
    );
    let forged = super::super::fallback_packages::with_additional_reason_result(
        result.clone(),
        reason.clone(),
        false,
    );
    assert!(UvCopyWitness::retained(&forged, &request, "block").is_none());

    let mut mutated = result.clone();
    mutated.packages[0].insert("recommendedFixVersion".into(), json!("3.0"));
    let mutated =
        super::super::fallback_packages::with_additional_reason_result(mutated, reason, true);
    assert!(UvCopyWitness::retained(&mutated, &request, "block").is_none());

    for code in ["external_tarball_source", "unknown_source_risk"] {
        let unsafe_reason = super::super::cloud_fallback_reason(code, "synthetic");
        assert!(fallback_suppresses_uv_copy(Some(&unsafe_reason), true));
        let rejected = super::super::fallback_packages::with_additional_reason_result(
            result.clone(),
            unsafe_reason,
            true,
        );
        assert!(UvCopyWitness::retained(&rejected, &request, "block").is_none());
    }
}

#[test]
fn only_a_unique_other_local_package_rule_can_explain_a_policy_override_reason() {
    let reason = object(json!({
        "code": "policy_override",
        "source": "policy",
        "severity": "low",
        "message": "Local synced policy rule allow-other matched this package request."
    }));
    let baseline = EvaluationDraft {
        enforcement: "offline_cached".into(),
        packages: vec![
            object(json!({"ecosystem": "pypi", "name": "example", "decision": "block"})),
            object(json!({
                "ecosystem": "pypi",
                "name": "other",
                "decision": "allow",
                "ruleId": "allow-other",
                "reasons": [reason.clone()]
            })),
        ],
        reasons: vec![reason.clone()],
        ..Default::default()
    };
    let ordinary = super::super::package_copy::uv_copy_draft_reasons_are_ordinary;
    assert!(ordinary(&baseline));

    let mut unbound = baseline.clone();
    unbound.packages.pop();
    assert!(!ordinary(&unbound));
    let mut same = baseline.clone();
    same.packages[1].insert("name".into(), json!("Example"));
    assert!(!ordinary(&same));
    let mut primary = baseline.clone();
    primary.packages[0].insert("reasons".into(), json!([reason.clone()]));
    assert!(!ordinary(&primary));
    let mut rule = baseline.clone();
    rule.packages[1].insert("ruleId".into(), json!("other-rule"));
    assert!(!ordinary(&rule));
    let mut cloud = baseline.clone();
    cloud.enforcement = "premium_cloud".into();
    assert!(!ordinary(&cloud));
    for code in [
        "insecure_source_url",
        "git_dependency_source",
        "unknown_global_reason",
    ] {
        let mut global = baseline.clone();
        global.reasons.push(object(json!({"code": code})));
        assert!(!ordinary(&global));
    }
}

#[test]
fn quoted_and_unquoted_redirect_specs_lose_their_distinction_at_the_copy_boundary() {
    let workspace = tempfile::tempdir().unwrap();
    let package = object(json!({
        "ecosystem": "pypi",
        "name": "example",
        "recommendedFixVersion": "2.0",
    }));
    for spec in ["example>=1", "example<2", "example>=1,<2"] {
        let unquoted = artifact(&format!("uv pip install {spec}"), workspace.path());
        let quoted = artifact(&format!("uv pip install '{spec}'"), workspace.path());
        assert_eq!(
            unquoted.metadata["redacted_command"],
            quoted.metadata["redacted_command"]
        );
        assert_eq!(unquoted.metadata["targets"], quoted.metadata["targets"]);
        assert_eq!(unquoted.artifact_id, quoted.artifact_id);
        for input in [unquoted, quoted] {
            let context = super::super::package_copy::request_fix_context(&input);
            assert!(fix_command_in(&context, &package).is_none());
        }
    }
    for spec in ["example==1.0", "example~=1.2"] {
        let input = artifact(&format!("uv pip install {spec}"), workspace.path());
        let context = super::super::package_copy::request_fix_context(&input);
        assert_eq!(fix_command_in(&context, &package).as_deref(), Some(FIX));
    }
}
