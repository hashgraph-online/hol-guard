use super::*;

/// Locally-decided block draft carrying the package's own reasons, mirroring
/// `_EvaluationDraft(..., reasons=tuple(_dict_items(package.get("reasons"))))`.
fn local_block_draft(
    package: Map<String, Value>,
    external_archive_source_hashes: Vec<String>,
) -> EvaluationDraft {
    EvaluationDraft {
        decision: "block".to_string(),
        enforcement: "free_local".to_string(),
        entitlement_state: "free".to_string(),
        cache_status: "miss".to_string(),
        reasons: dict_items(package.get("reasons")),
        packages: vec![package],
        policy_version: "local:none".to_string(),
        external_archive_source_hashes,
        ..Default::default()
    }
}

#[allow(dead_code, clippy::too_many_arguments)]
pub(super) fn evaluate_non_registry_sources(
    deps: &SupplyChainEvalDeps<'_>,
    artifact: &GuardArtifact,
    store: &dyn SupplyChainStore,
    workspace_dir: Option<&Path>,
    targets: &[Map<String, Value>],
    package_intent_hash: &str,
    now_value: &str,
    external_archive_network_authorized: bool,
    retain_external_archive_blob: bool,
) -> Option<PackageEvalResult> {
    if let Some(target) = targets.iter().find(|target| {
        optional_string(target.get("source_invalid_reason")).as_deref()
            == Some(crate::package_intent_parser::blood::UNIDENTIFIED)
    }) {
        let package = heuristic_package_result(
            target,
            "block",
            crate::package_intent_parser::blood::UNIDENTIFIED,
            "Guard could not identify the Blood package. Specify a literal source and package name.",
            "high",
        );
        let draft = local_block_draft(package, Vec::new());
        let result = finalize_evaluation(deps, &draft, package_intent_hash, None);
        persist_evidence(deps, store, artifact, &result, now_value);
        return Some(result);
    }
    if let Some(target) = targets.iter().find(|target| {
        optional_string(target.get("source_invalid_reason")).as_deref()
            == Some(crate::package_intent_parser::NPM_CONFIG_PACKAGE_UNIDENTIFIED)
    }) {
        let package = heuristic_package_result(
            target,
            "block",
            crate::package_intent_parser::NPM_CONFIG_PACKAGE_UNIDENTIFIED,
            "npm configuration adds a package to this npx command, and Guard could not read that package's name.",
            "high",
        );
        let draft = local_block_draft(package, Vec::new());
        let result = finalize_evaluation(deps, &draft, package_intent_hash, None);
        persist_evidence(deps, store, artifact, &result, now_value);
        return Some(result);
    }
    let external_archive_targets: Vec<&Map<String, Value>> = targets
        .iter()
        .filter(|t| target_is_external_https_archive(t))
        .collect();
    let external_archive_source_hashes: Vec<String> = external_archive_targets
        .iter()
        .filter_map(|t| optional_string(t.get("source_url")))
        .map(|u| stable_digest_hex(u.as_bytes()))
        .collect();

    // `external_archive_targets` gate (:365-410) — local two-phase evaluation.
    if !external_archive_targets.is_empty() {
        if external_archive_targets.len() > EXTERNAL_ARCHIVE_MAX_TARGETS {
            let limit_package = heuristic_package_result(
                external_archive_targets[0],
                "block",
                "external_archive_target_limit",
                "External archive request exceeded Guard's per-command target limit.",
                "high",
            );
            let draft = local_block_draft(limit_package, external_archive_source_hashes.clone());
            let result = finalize_evaluation(deps, &draft, package_intent_hash, None);
            persist_evidence(deps, store, artifact, &result, now_value);
            return Some(result);
        }
        if external_archive_targets.len() != targets.len() {
            let mixed_package = heuristic_package_result(
                external_archive_targets[0],
                "block",
                "external_archive_mixed_request_unsupported",
                "External archives must be installed in a separate command so Guard can preserve registry advisory evaluation and bind the inspected blob to execution.",
                "high",
            );
            let draft = local_block_draft(mixed_package, external_archive_source_hashes.clone());
            let result = finalize_evaluation(deps, &draft, package_intent_hash, None);
            persist_evidence(deps, store, artifact, &result, now_value);
            return Some(result);
        }
        let external_archive_draft = heuristic_result(
            deps,
            artifact,
            store,
            targets,
            workspace_dir,
            external_archive_network_authorized,
            retain_external_archive_blob,
            external_archive_network_authorized
                .then(|| monotonic_seconds() + EXTERNAL_ARCHIVE_REQUEST_TIMEOUT_SECONDS),
        )
        .unwrap_or_else(|| EvaluationDraft {
            decision: "block".to_string(),
            enforcement: "free_local".to_string(),
            entitlement_state: "free".to_string(),
            cache_status: "miss".to_string(),
            packages: Vec::new(),
            reasons: vec![{
                let mut r = Map::new();
                r.insert(
                    "code".to_string(),
                    Value::String("external_archive_inspection_incomplete".to_string()),
                );
                r.insert(
                    "message".to_string(),
                    Value::String(
                        "Guard could not establish an external archive evaluation.".to_string(),
                    ),
                );
                r.insert("severity".to_string(), Value::String("high".to_string()));
                r.insert(
                    "source".to_string(),
                    Value::String("guard-local".to_string()),
                );
                r
            }],
            matched_rule_id: None,
            exception_id: None,
            refresh_required: false,
            record_monitor_evidence: false,
            bundle_version: None,
            policy_version: "local:none".to_string(),
            ..Default::default()
        });
        // Ensure source hashes are carried even when heuristic_result produced
        // its own (or none).
        let mut external_archive_draft = external_archive_draft;
        if external_archive_draft
            .external_archive_source_hashes
            .is_empty()
        {
            external_archive_draft.external_archive_source_hashes =
                external_archive_source_hashes.clone();
        }
        let external_archive_result =
            finalize_evaluation(deps, &external_archive_draft, package_intent_hash, None);
        persist_evidence(deps, store, artifact, &external_archive_result, now_value);
        return Some(external_archive_result);
    }

    // `source_review_targets` gate (:411-440) — npm source-review path.
    let source_review_targets: Vec<&Map<String, Value>> = targets
        .iter()
        .filter(|t| target_requires_npm_source_review(t))
        .collect();
    if !source_review_targets.is_empty() {
        if source_review_targets.len() != targets.len() {
            let mixed_source_package = heuristic_package_result(
                source_review_targets[0],
                "block",
                "npm_source_mixed_request_unsupported",
                "npm source dependencies must be installed separately so Guard can preserve registry advisory evaluation and source approval identity.",
                "high",
            );
            let draft = local_block_draft(mixed_source_package, Vec::new());
            let result = finalize_evaluation(deps, &draft, package_intent_hash, None);
            persist_evidence(deps, store, artifact, &result, now_value);
            return Some(result);
        }
        let source_review_draft = heuristic_result(
            deps,
            artifact,
            store,
            targets,
            workspace_dir,
            external_archive_network_authorized,
            retain_external_archive_blob,
            None,
        )
        .unwrap_or_else(|| EvaluationDraft {
            decision: "block".to_string(),
            enforcement: "free_local".to_string(),
            entitlement_state: "free".to_string(),
            cache_status: "miss".to_string(),
            packages: Vec::new(),
            reasons: vec![{
                let mut r = Map::new();
                r.insert(
                    "code".to_string(),
                    Value::String("npm_source_review_incomplete".to_string()),
                );
                r.insert(
                    "message".to_string(),
                    Value::String(
                        "Guard could not complete source review for this npm package.".to_string(),
                    ),
                );
                r.insert("severity".to_string(), Value::String("high".to_string()));
                r.insert(
                    "source".to_string(),
                    Value::String("guard-local".to_string()),
                );
                r
            }],
            matched_rule_id: None,
            exception_id: None,
            refresh_required: false,
            record_monitor_evidence: false,
            bundle_version: None,
            policy_version: "local:none".to_string(),
            ..Default::default()
        });
        let source_review_result =
            finalize_evaluation(deps, &source_review_draft, package_intent_hash, None);
        persist_evidence(deps, store, artifact, &source_review_result, now_value);
        return Some(source_review_result);
    }

    None
}

// Apply the local finding after any cache, bundle or online decision and
// before resolving the user's direct-source preference.
pub(super) fn blood_source_review(
    targets: &[Map<String, Value>],
    result: &mut PackageEvalResult,
) -> bool {
    if decision_rank(&result.decision) >= decision_rank("ask") {
        return false;
    }
    let Some((target, source)) = targets.iter().find_map(|target| {
        optional_string(target.get("source_url")).map(|source| (target, source))
    }) else {
        return false;
    };
    let code = if source.starts_with("file:") {
        "local_path_dependency_source"
    } else {
        "git_dependency_source"
    };
    let package = heuristic_package_result(
        target,
        "ask",
        code,
        "Blood installs this dependency from a direct source.",
        "medium",
    );
    result.reasons.extend(dict_items(package.get("reasons")));
    result.packages.push(package);
    true
}

#[test]
fn blood_source_policy_and_identity() {
    use crate::package_intent_common::build_package_request_artifact;
    use crate::package_intent_parser::parse_package_intent;
    let request = |source: &str, pin: &str| {
        let command = format!("blood pkg add {source} --name lib --hash blake3:{pin}");
        let intent = parse_package_intent(&command, None, None, None, None).unwrap();
        let artifact = build_package_request_artifact("cli", &intent, "", "workspace");
        let targets = super::targets::targets_from_artifact(&artifact);
        assert!(!targets[0]["source_url"].as_str().unwrap().contains('?'));
        for (enforcement, cache) in [("cloud", "miss"), ("bundle", "miss"), ("cloud", "hit")] {
            let mut result = PackageEvalResult {
                enforcement: enforcement.into(),
                cache_status: cache.into(),
                decision: "allow".into(),
                ..Default::default()
            };
            assert!(blood_source_review(&targets, &mut result));
            result.decision = "block".into();
            assert!(!blood_source_review(&targets, &mut result));
        }
        (artifact.artifact_id, targets[0]["source_identity"].clone())
    };
    let source = "https://example.org/lib.git?ref=one";
    let baseline = request(source, "a");
    for different in [
        request(source, "b"),
        request("https://example.org/lib.git?ref=two", "a"),
    ] {
        assert_ne!(baseline.0, different.0);
        assert_ne!(baseline.1, different.1);
    }
    request("../lib", "a");
}

const BLOOD_UPDATE_RESOLUTION_CODE: &str = "blood_update_resolution";

pub fn blood_update_intent(artifact: &GuardArtifact) -> bool {
    // Aggregation keeps per-command notes even when an install takes precedence.
    matches!(
        artifact.metadata["package_manager"].as_str(),
        Some("blood" | "multi")
    ) && artifact.metadata["notes"]
        .as_array()
        .is_some_and(|notes| notes.iter().any(|note| note == "blood pkg update"))
}

/// Refusal-only marker carried by the existing native evaluation wire.
pub fn blood_update_requires_fresh_approval(evaluation: &Value) -> bool {
    evaluation
        .get("reasons")
        .and_then(Value::as_array)
        .is_some_and(|reasons| blood_update_reasons_require_fresh_approval(reasons))
}

pub fn blood_update_reasons_require_fresh_approval(reasons: &[Value]) -> bool {
    has_update_marker(reasons.iter().filter_map(Value::as_object))
}

fn has_update_marker<'a>(mut reasons: impl Iterator<Item = &'a Map<String, Value>>) -> bool {
    reasons.any(|reason| {
        reason.get("code").and_then(Value::as_str) == Some(BLOOD_UPDATE_RESOLUTION_CODE)
    })
}

// A lock describes the previous install. An update resolves manifests again.
// Require review even if the previous selection was allowed or cached.
pub(super) fn blood_update_review(
    artifact: &GuardArtifact,
    result: &mut PackageEvalResult,
) -> bool {
    if !blood_update_intent(artifact) {
        return false;
    }
    let needs_review = decision_rank(&result.decision) < decision_rank("ask");
    if has_update_marker(result.reasons.iter()) {
        return needs_review;
    }
    let mut target = Map::new();
    target.insert("ecosystem".into(), Value::String("blood".into()));
    target.insert(
        "package_name".into(),
        Value::String("workspace dependencies".into()),
    );
    let package = heuristic_package_result(
        &target,
        "ask",
        BLOOD_UPDATE_RESOLUTION_CODE,
        "Blood resolves dependencies from manifests again. Guard cannot confirm the new sources before this update.",
        "high",
    );
    result.reasons.extend(dict_items(package.get("reasons")));
    if needs_review {
        result.packages.push(package);
    }
    needs_review
}

#[cfg(test)]
#[path = "source_review_blood_update_tests.rs"]
mod blood_update_tests;

pub(super) fn apply_blood_findings(
    deps: &SupplyChainEvalDeps<'_>,
    artifact: &GuardArtifact,
    store: &dyn SupplyChainStore,
    workspace_dir: Option<&Path>,
    mut result: PackageEvalResult,
) -> PackageEvalResult {
    let manager = &artifact.metadata["package_manager"];
    if manager != "blood" && manager != "multi" {
        return result;
    }
    let removes = artifact.metadata["notes"]
        .as_array()
        .is_some_and(|notes| notes.iter().any(|note| note == "blood pkg remove"));
    let raw = store.get_sync_payload(crate::blood_index::CACHE_KEY);
    let now = crate::supply_chain_bundle::now_seconds() as u64;
    let index = raw.as_ref().and_then(|raw| {
        let workspace = store.get_cloud_workspace_id()?;
        let keys = store.get_sync_payload("supply_chain_bundle_keyring")?;
        crate::blood_index::verify(raw, &keys, &workspace, now, true)
    });
    let saved_list = store.get_sync_payload(crate::blood_free_list::CACHE_KEY);
    let list = saved_list
        .as_ref()
        .and_then(|raw| crate::blood_free_list::verify(raw, now, true));
    let account = store
        .get_cloud_workspace_id()
        .is_some_and(|id| !id.trim().is_empty());
    let policy = crate::blood_releases::workspace_policy(
        store,
        now,
        crate::blood_releases::project_name(workspace_dir).as_deref(),
    );
    let mut required = "ask";
    let mut changed = false;
    for target in super::targets::targets_from_artifact(artifact) {
        if target.get("ecosystem").and_then(Value::as_str) != Some("blood")
            || target
                .get("source_url")
                .and_then(Value::as_str)
                .is_some_and(|url| url.starts_with("file:"))
        {
            continue;
        }
        // A removal beside an install installs nothing itself. Its target is a
        // bare name: no source, and not marked as an update.
        let field = |key: &str| target.get(key).and_then(Value::as_str).unwrap_or_default();
        if removes
            && field("source_url").is_empty()
            && field("source_invalid_reason").is_empty()
            && !field("raw_spec").contains(" --")
        {
            continue;
        }
        for (code, message) in crate::blood_releases::install_findings(
            account,
            index.as_ref(),
            list.as_ref(),
            &target,
            now,
            &policy,
        ) {
            let name = target
                .get("package_name")
                .and_then(Value::as_str)
                .unwrap_or("Blood");
            let message = if code == "blood_unknown" && index.is_none() {
                format!("Blood index: {message}")
            } else {
                format!("Blood index: {name}: {message}")
            };
            let action = if matches!(
                code,
                "blood_unchecked" | "blood_stop" | "blood_rule_stop" | "blood_policy_unavailable"
            ) {
                required = "block";
                "block"
            } else {
                "ask"
            };
            let package = heuristic_package_result(&target, action, code, &message, "high");
            let existing = result.packages.iter_mut().find(|entry| {
                entry.get("direct") == Some(&Value::Bool(true))
                    && [
                        "ecosystem",
                        "name",
                        "namespace",
                        "requestedVersion",
                        "sourceIdentity",
                    ]
                    .iter()
                    .all(|key| entry.get(*key) == package.get(*key))
            });
            if let Some(entry) = existing {
                let mut reasons = dict_items(package.get("reasons"));
                reasons.extend(dict_items(entry.get("reasons")));
                entry.insert(
                    "reasons".into(),
                    Value::Array(reasons.into_iter().map(Value::Object).collect()),
                );
                if decision_rank(
                    entry
                        .get("decision")
                        .and_then(Value::as_str)
                        .unwrap_or_default(),
                ) < decision_rank(action)
                {
                    entry.insert("decision".into(), Value::String(action.into()));
                }
            } else {
                result.packages.push(package);
            }
            changed = true;
        }
    }
    if blood_update_intent(artifact) && policy.requires_refresh() && required != "block" {
        let mut target = Map::new();
        target.insert("ecosystem".into(), json!("blood"));
        target.insert("package_name".into(), json!("workspace dependencies"));
        let package = heuristic_package_result(
            &target,
            "block",
            crate::blood_releases::POLICY_UNAVAILABLE,
            crate::blood_releases::POLICY_REFRESH_MESSAGE,
            "high",
        );
        result.packages.push(package);
        required = "block";
        changed = true;
    }
    if !changed {
        return result;
    }
    let decision = if decision_rank(&result.decision) > decision_rank(required) {
        result.decision.clone()
    } else {
        required.to_owned()
    };
    super::review_triggers::refinalize(deps, artifact, result, decision)
}
