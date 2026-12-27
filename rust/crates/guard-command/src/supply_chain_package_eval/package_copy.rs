use super::*;

#[path = "package_copy_uv.rs"]
mod uv_copy;
use uv_copy::uv_fix_prefix;

/// `_normalize_package_user_copy` (:1507-1524).
// supply_chain_package_eval.py:1507-1524
pub(super) fn normalize_package_user_copy(
    user_copy: &SupplyChainUserCopy,
    policy_action: GuardAction,
) -> SupplyChainUserCopy {
    let mut dashboard_url = user_copy.dashboard_url.clone();
    if looks_like_cloud_inbox_url(dashboard_url.as_deref()) {
        dashboard_url = None;
    }
    let mut harness_message = CLOUD_INBOX_URL_RE
        .replace_all(user_copy.harness_message.as_str(), "")
        .trim()
        .to_string();
    harness_message = harness_message
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    harness_message = strip_review_evidence_tail(&harness_message);
    let terminal_action = matches!(
        policy_action,
        GuardAction::SandboxRequired | GuardAction::Block
    );
    if terminal_action {
        dashboard_url = None;
        harness_message = LEGACY_LOCAL_APPROVAL_INSTRUCTION_RE
            .replace_all(&harness_message, "")
            .to_string();
        harness_message = LOCAL_APPROVAL_INSTRUCTION_RE
            .replace_all(&harness_message, "")
            .to_string();
        harness_message = LOCAL_APPROVAL_REQUEST_URL_RE
            .replace_all(&harness_message, "")
            .to_string();
        harness_message = LOCAL_REVIEW_INSTRUCTION_RE
            .replace_all(&harness_message, "")
            .to_string();
        harness_message = harness_message
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .trim()
            .to_string();
    }
    let needs_local_review = matches!(
        policy_action,
        GuardAction::Review | GuardAction::RequireReapproval
    );
    if needs_local_review
        && !harness_message
            .to_ascii_lowercase()
            .contains("review this request in hol guard, then retry.")
    {
        harness_message = format!("{harness_message} {LOCAL_REVIEW_INSTRUCTION}")
            .trim()
            .to_string();
    }
    SupplyChainUserCopy {
        title: user_copy.title.clone(),
        summary: user_copy.summary.clone(),
        next_step: user_copy.next_step.clone(),
        dashboard_url,
        harness_message,
    }
}

/// `_with_support_metadata` (:4746-4751).
// supply_chain_package_eval.py:4746-4751
pub(super) fn with_support_metadata(package: &Map<String, Value>) -> Map<String, Value> {
    let ecosystem =
        optional_string(package.get("ecosystem")).unwrap_or_else(|| "unsupported".to_string());
    let metadata = crate::local_supply_chain::ecosystem_support_metadata(&ecosystem);
    let mut enriched = package.clone();
    if let Some(v) = metadata.get("support_level") {
        enriched.insert("supportLevel".to_string(), v.clone());
    }
    if let Some(v) = metadata.get("support_label") {
        enriched.insert("supportLabel".to_string(), v.clone());
    }
    enriched
}

/// `_package_display_name` (:4989-4995).
// supply_chain_package_eval.py:4989-4995
pub(super) fn package_display_name(package: &Map<String, Value>) -> String {
    if let Some(alias) = optional_string(package.get("alias")) {
        return alias;
    }
    let namespace = optional_string(package.get("namespace"));
    let name = optional_string(package.get("name")).unwrap_or_else(|| "package".to_string());
    match namespace {
        Some(ns) => format!("{ns}/{name}"),
        None => name,
    }
}

/// `_package_install_target` (:4980-4986).
// supply_chain_package_eval.py:4980-4986
pub(super) fn package_install_target(package: &Map<String, Value>) -> String {
    let alias = optional_string(package.get("alias"));
    let mut no_alias = package.clone();
    no_alias.remove("alias");
    let package_name = package_display_name(&no_alias);
    let ecosystem = optional_string(package.get("ecosystem")).unwrap_or_else(|| "npm".to_string());
    match (alias, ecosystem.as_str()) {
        (Some(a), "npm") => format!("{a}@npm:{package_name}"),
        (Some(a), _) => a,
        (None, _) => package_name,
    }
}

/// `_fix_command` (:4949-4972).
// supply_chain_package_eval.py:4949-4972
pub(super) fn fix_command(package: &Map<String, Value>) -> Option<String> {
    let package_name = package_install_target(package);
    let fix_version = optional_string(package.get("recommendedFixVersion"))?;
    let ecosystem = optional_string(package.get("ecosystem")).unwrap_or_else(|| "npm".to_string());
    let package_manager =
        optional_string(package.get("packageManager")).unwrap_or_else(|| "npm".to_string());
    if fix_version.is_empty() {
        return None;
    }
    if ecosystem == "pypi" {
        return Some(match package_manager.as_str() {
            "uv" => format!("{} {package_name}=={fix_version}", uv_fix_prefix(package)?),
            "poetry" => format!("poetry add {package_name}@{fix_version}"),
            "pipenv" => format!("pipenv install {package_name}=={fix_version}"),
            _ => format!("pip install {package_name}=={fix_version}"),
        });
    }
    Some(match package_manager.as_str() {
        "pnpm" => format!("pnpm add {package_name}@{fix_version}"),
        "yarn" => format!("yarn add {package_name}@{fix_version}"),
        "bun" => format!("bun add {package_name}@{fix_version}"),
        _ => format!("npm install {package_name}@{fix_version}"),
    })
}

/// Source and alias metadata that cannot be converted to a plain UV pin.
/// Both normalized package copy and raw cloud copy facts use this check.
pub(super) const UV_COPY_SOURCE_FIELDS: &[&str] = &[
    "alias",
    "namespace",
    "sourceIdentity",
    "sourceRepository",
    "sourceRevisionKind",
    "sourceUrl",
    "sourceKind",
    "source_identity",
    "source_repository",
    "source_revision_kind",
    "source_url",
    "source_kind",
];

pub(super) fn uv_copy_source_fields_absent(package: &Map<String, Value>) -> bool {
    UV_COPY_SOURCE_FIELDS
        .iter()
        .all(|key| match package.get(*key) {
            None | Some(Value::Null) => true,
            Some(Value::String(value)) => value.is_empty(),
            _ => false,
        })
}

pub(super) fn uv_copy_reasons_are_ordinary(value: Option<&Value>, raw_cloud: bool) -> bool {
    uv_copy::ordinary_copy_reason_rows(value, raw_cloud)
}

pub(super) fn uv_copy_draft_reasons_are_ordinary(draft: &EvaluationDraft) -> bool {
    uv_copy::draft_reasons_are_ordinary(draft)
}

/// Private fix-context entry, only set by the local cloud response merger.
/// It never belongs in the normalized package result or evidence payload.
pub(super) const UV_CLOUD_COPY_FACTS: &str = "uvCloudCopyFacts";

/// The fix command for `package`, with the package manager and command taken
/// from the request where the package result does not carry its own.
pub(super) fn fix_command_in(
    request: &Map<String, Value>,
    package: &Map<String, Value>,
) -> Option<String> {
    let mut described = package.clone();
    // Never accept an alleged copy origin flag from a package payload.
    described.remove(UV_CLOUD_COPY_FACTS);
    for (key, value) in request {
        if key.as_str() != UV_CLOUD_COPY_FACTS && optional_string(described.get(key)).is_none() {
            described.insert(key.clone(), value.clone());
        }
    }
    if let Some(facts) = request
        .get(UV_CLOUD_COPY_FACTS)
        .filter(|_| optional_string(described.get("packageManager")).as_deref() == Some("uv"))
    {
        let facts = facts.as_object()?;
        if facts.get("sourceFree").and_then(Value::as_bool) != Some(true) {
            return None;
        }
        if facts.get("explicitTransitive").and_then(Value::as_bool) != Some(true) {
            // The normalized cloud direct flag may have been inferred
            // from a path; only explicit raw false proves transitive.
            described.insert("direct".to_owned(), Value::Null);
        }
    }
    fix_command(&described)
}

/// What `fix_command_in` needs to know about the request.
pub(super) fn request_fix_context(artifact: &GuardArtifact) -> Map<String, Value> {
    [
        ("packageManager", "package_manager"),
        ("redactedCommand", "redacted_command"),
    ]
    .into_iter()
    .filter_map(|(key, source)| {
        let value = optional_string(artifact.metadata.get(source))?;
        Some((key.to_owned(), Value::String(value)))
    })
    .collect()
}

/// Refinalizing a projected package result has lost raw cloud provenance.
/// Do not generate a new UV hint from this projection. The finalizer may
/// carry only a separately validated, locally minted copy witness.
pub(super) fn rebuilt_fix_context(artifact: &GuardArtifact) -> Map<String, Value> {
    let mut context = request_fix_context(artifact);
    context.insert(UV_CLOUD_COPY_FACTS.to_owned(), Value::Null);
    context
}

/// Up to two packages after the first that Guard did not simply allow.
pub(super) fn also_flagged(packages: &[Map<String, Value>]) -> Vec<String> {
    packages
        .iter()
        .skip(1)
        .filter(|package| optional_string(package.get("decision")).as_deref() != Some("allow"))
        .take(2)
        .map(package_display_name)
        .collect()
}

/// `_result_package_identity` (:5073-5099).
// supply_chain_package_eval.py:5073-5099
pub(super) fn result_package_identity(
    identity_api: &dyn PackageIdentityApi,
    package: &Map<String, Value>,
) -> (String, String, String, String, String, String) {
    let ecosystem = optional_string(package.get("ecosystem"));
    let name = optional_string(package.get("name")).unwrap_or_else(|| "package".to_string());
    let namespace = optional_string(package.get("namespace"));
    let version = optional_string(package.get("resolvedVersion"))
        .or_else(|| optional_string(package.get("requestedVersion")));
    if let Some(eco) = &ecosystem {
        if let Ok(identity) = identity_api.canonical_package_identity(
            eco,
            namespace.as_deref(),
            &name,
            version.as_deref().unwrap_or("*"),
        ) {
            return (
                "canonical".to_string(),
                identity.ecosystem,
                identity.namespace.unwrap_or_default(),
                identity.name,
                identity.version,
                String::new(),
            );
        }
    }
    let opaque_sha256 = stable_digest_hex(
        serde_json::to_string(&Value::Object(package.clone()))
            .unwrap_or_default()
            .as_bytes(),
    );
    (
        "opaque".to_string(),
        ecosystem.unwrap_or_default(),
        namespace.unwrap_or_default(),
        name,
        version.unwrap_or_default(),
        opaque_sha256,
    )
}

/// `_evidence_id` (:5060-5070).
// supply_chain_package_eval.py:5060-5070
pub(super) fn evidence_id(
    identity_api: &dyn PackageIdentityApi,
    package_intent_hash: &str,
    package: &Map<String, Value>,
) -> String {
    let decision =
        optional_string(package.get("decision")).unwrap_or_else(|| "monitor".to_string());
    let dependency_path =
        optional_string(package.get("dependencyPath")).unwrap_or_else(|| "direct".to_string());
    let identity = result_package_identity(identity_api, package);
    let identity_payload = json!({
        "decision": decision,
        "dependency_path": dependency_path,
        "package_identity": [
            identity.0,
            identity.1,
            identity.2,
            identity.3,
            identity.4,
            identity.5,
        ],
        "package_intent_hash": package_intent_hash,
    });
    let encoded = serde_json::to_string(&identity_payload).unwrap_or_default();
    format!(
        "evidence-{}",
        stable_digest_hex_len(encoded.as_bytes(), Some(16))
    )
}

/// `_should_record_package` (:5055-5057).
// supply_chain_package_eval.py:5055-5057
pub(super) fn should_record_package(package: &Map<String, Value>, decision: &str) -> bool {
    let package_decision =
        optional_string(package.get("decision")).unwrap_or_else(|| decision.to_string());
    matches!(package_decision.as_str(), "block" | "ask" | "warn") || decision == "monitor"
}

/// `_looks_like_cloud_inbox_url` (:1536-1540).
// supply_chain_package_eval.py:1536-1540
pub(super) fn looks_like_cloud_inbox_url(url: Option<&str>) -> bool {
    let Some(url) = url else { return false };
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return false;
    }
    // The Python uses urllib.parse.urlparse; we match on the path suffix.
    let path = trimmed
        .split("://")
        .nth(1)
        .and_then(|rest| rest.find('/').map(|i| &rest[i..]))
        .unwrap_or(trimmed)
        .trim_end_matches('/');
    path == "/guard/inbox"
}

/// `_strip_review_evidence_tail` (:1530-1533).
// supply_chain_package_eval.py:1530-1533
pub(super) fn strip_review_evidence_tail(message: &str) -> String {
    let stripped = message.trim();
    let lower = stripped.to_ascii_lowercase();
    for suffix in [
        "Review evidence: .",
        "Review evidence:.",
        "Review evidence:",
    ] {
        if lower.ends_with(&suffix.to_ascii_lowercase()) {
            return stripped[..stripped.len() - suffix.len()]
                .trim_end()
                .to_string();
        }
    }
    stripped.to_string()
}

/// `_normalize_bundle_action` (:4832-4837).
// supply_chain_package_eval.py:4832-4837
pub(super) fn normalize_bundle_action(value: &str) -> String {
    if value == "review" {
        return "ask".to_string();
    }
    if decision_rank_map().contains_key(value) {
        return value.to_string();
    }
    "monitor".to_string()
}

/// `_EvaluationDraft.to_dict` (:221-231 in the dataclass body).
// supply_chain_package_eval.py:221-231
impl EvaluationDraft {
    pub fn to_dict(&self) -> Value {
        json_obj(vec![
            ("decision", Value::String(self.decision.clone())),
            ("enforcement", Value::String(self.enforcement.clone())),
            (
                "entitlement_state",
                Value::String(self.entitlement_state.clone()),
            ),
            ("cache_status", Value::String(self.cache_status.clone())),
            (
                "packages",
                Value::Array(self.packages.iter().cloned().map(Value::Object).collect()),
            ),
            (
                "reasons",
                Value::Array(self.reasons.iter().cloned().map(Value::Object).collect()),
            ),
            (
                "matched_rule_id",
                self.matched_rule_id
                    .clone()
                    .map(Value::String)
                    .unwrap_or(Value::Null),
            ),
            (
                "exception_id",
                self.exception_id
                    .clone()
                    .map(Value::String)
                    .unwrap_or(Value::Null),
            ),
            ("refresh_required", Value::Bool(self.refresh_required)),
            (
                "record_monitor_evidence",
                Value::Bool(self.record_monitor_evidence),
            ),
            (
                "bundle_version",
                self.bundle_version
                    .clone()
                    .map(Value::String)
                    .unwrap_or(Value::Null),
            ),
            ("policy_version", Value::String(self.policy_version.clone())),
            (
                "external_archive_inspection",
                Value::Array(
                    self.external_archive_downloads
                        .iter()
                        .map(|d| {
                            json_obj(vec![
                                ("sha256", Value::String(d.sha256.clone())),
                                ("size", Value::Number(d.size.into())),
                                (
                                    "source_url_hash",
                                    Value::String(stable_digest_hex(d.source_url.as_bytes())),
                                ),
                                (
                                    "final_url_hash",
                                    Value::String(stable_digest_hex(d.final_url.as_bytes())),
                                ),
                            ])
                        })
                        .collect(),
                ),
            ),
            (
                "external_archive_source_hashes",
                Value::Array(
                    self.external_archive_source_hashes
                        .iter()
                        .cloned()
                        .map(Value::String)
                        .collect(),
                ),
            ),
        ])
    }
}
