//! What the index, the public list and the workspace rules say about the Blood
//! packages of an install.
use super::source_review::blood_update_intent;
use super::*;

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
        &crate::blood_releases::project_names(workspace_dir),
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
