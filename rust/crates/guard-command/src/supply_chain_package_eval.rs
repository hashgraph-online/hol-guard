//! Rust port of `runtime/supply_chain_package_eval.py` — local package-request
//! evaluation for HOL Guard supply-chain protection.
//!
//! The Python dependencies below are reached either through the injected seams
//! of `SupplyChainEvalDeps` or through a module this crate already owns. A seam
//! is not evidence that the module behind it is unported — several of these are
//! injected precisely so the evaluator can be tested without its runtime — so
//! each entry says which it is, and names the Rust module when one exists.
//!   - `supply_chain_support.ecosystem_support_metadata` — reused from
//!     `supply_chain_support`.
//!   - `text.ensure_terminal_punctuation` — local port.
//!   - `workspace_path_guard.{read_bytes_within_workspace,read_text_within_workspace,
//!     resolve_path_within_workspace}` — `resolve_path_within_workspace` reused
//!     from `package_intent_common`; the read wrappers are local ports.
//!   - `stable_digest.stable_digest_hex` — reused from `local_supply_chain`.
//!   - `action_lattice.normalize_guard_action_result` — reused.
//!   - `config.{load_guard_config,resolve_risk_action}` — `resolve_risk_action`
//!     reused; `load_guard_config` is a seam.
//!   - `native_archive_inspection.inspect_archive_native` — seam.
//!   - `package_firewall_entitlement.resolve_package_firewall_entitlement` — seam.
//!   - `store.GuardStore` — `local_supply_chain::SupplyChainStore` seam.
//!   - `store_evidence.EvidenceRecord` — `Value`-dict seam.
//!   - `js_semver.{highest_js_version_for_selector,version_matches_js_selector}` —
//!     ported in `js_semver`; still reached here through the `JsSemverApi`
//!     seam, which is what per-package policy resolution is injected on.
//!   - `lockfile_evaluation_support.*` / `lockfile_parse_result.*` — ported in
//!     `lockfile_parse`, with the callers in `lockfile_evidence`,
//!     `lockfile_helpers` and `lockfile_validate`; the evaluator reaches them
//!     through the `LockfileParseApi` seam.
//!   - `manifest_dependency_targets.evaluation_targets` — ported in
//!     `manifest_dependency_targets`. `ManifestDepsApi` carries the two
//!     `package_manifest_diff` entry points, not this one: the resident seam
//!     for it was a stub that never produced `manifest_unsynced`.
//!   - `npm_policy_range.*` — ported in `package_resolution`; called directly,
//!     with no seam.
//!   - `npm_source_spec.NpmSourceSpec`/`parse_npm_source_spec` — reused from
//!     the `npm_source_spec` module.
//!   - `restricted_archive_download.*` — that module only re-exports
//!     `native_archive_acquisition` and `restricted_archive_contract`, both
//!     ported in `restricted_archive`; the network path is reached here
//!     through the `RestrictedArchiveApi` seam.
//!   - `supply_chain_bundle*.*` — ported in `supply_chain_bundle`; reached
//!     here through the `SupplyChainBundleResponse`/`…Package` shapes and the
//!     `SupplyChainBundleApi` seam for freshness/cached evaluation.
//!   - `supply_chain_package_identity.*` — reused from
//!     `supply_chain_package_identity`.
//!   - `subprocess` (bundled pip audit fallback) — `// TODO(deps): subprocess`
//!     fail-closed stub.
//!   - `urllib.request.urlopen` (cloud validation) — reached through
//!     `GuardSyncRunnerApi::urlopen_json_with_timeout_retry`.
//!   - `importlib.metadata` (bundled pip detection) — not a seam: there is no
//!     interpreter to ask, so `package_outcomes::installed_project_version`
//!     resolves the guard's own distribution and reports not-found otherwise.
//!   - `guard_sync` — `GuardSyncRunnerApi` seam. `evidence_store` — the
//!     `StoreExtrasApi::add_evidence` seam.
//!
//! serde_json::Map is a BTreeMap, so all emitted JSON maps are key-sorted by
//! construction — matching Python `dict` literal order only where byte-parity
//! requires `write_spaced_sorted_json`/`serde_json::to_string` compact paths.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use regex::{Regex, RegexBuilder};
use serde_json::{json, Map, Value};

use crate::action_lattice::{normalize_guard_action_result, UNKNOWN_GUARD_ACTION_REASON};
use crate::effect_decision::GuardAction;
use crate::guard_sync_transport::{cloud_edge_block_reason, SyncBudget};
use crate::local_supply_chain::{
    resolve_risk_action, stable_digest_hex, stable_digest_hex_len, GuardConfig, SupplyChainStore,
};
use crate::npm_source_spec::{parse_npm_source_spec, NpmSourceSpec};
use crate::package_intent_common::{
    resolve_path_within_workspace, split_python_extras, GuardArtifact,
};

#[path = "supply_chain_package_eval/contracts.rs"]
mod contracts;
use contracts::{
    cloud_evaluate_timeouts, decision_rank_map, decision_to_guard_action, dict_items,
    dist_tag_range_ecosystems, ensure_terminal_punctuation, json_obj, optional_string,
    registry_default_ranges, severity_rank_map, string_tuple, value_str,
    CLOUD_EVALUATE_BUDGET_SECONDS, CLOUD_INBOX_URL_RE, EXTERNAL_ARCHIVE_MAX_AGGREGATE_BYTES,
    EXTERNAL_ARCHIVE_MAX_TARGETS, LEGACY_LOCAL_APPROVAL_INSTRUCTION_RE,
    LOCAL_APPROVAL_INSTRUCTION_RE, LOCAL_APPROVAL_REQUEST_URL_RE, LOCAL_REVIEW_INSTRUCTION_RE,
    LOCKFILE_PARSE_BUDGET_SECONDS, NAMED_SOURCE_SEPARATOR_RE, TARBALL_SCAN_MAX_BYTES,
};
pub use contracts::{
    EXTERNAL_ARCHIVE_REQUEST_TIMEOUT_SECONDS, TARBALL_SCAN_MAX_FILES,
    TARBALL_SCAN_MAX_PACKAGE_JSON_BYTES, TARBALL_SCAN_TIMEOUT_SECONDS,
};
#[path = "supply_chain_package_eval/result_models.rs"]
mod result_models;

pub use result_models::{PackageEvalResult, SupplyChainUserCopy};
#[path = "supply_chain_package_eval/review_settlement.rs"]
mod review_settlement;
pub use review_settlement::{DEFAULT_BLOCK_MESSAGE, REVIEW_SETTLEMENT_KEY};
#[path = "supply_chain_package_eval/service_contracts.rs"]
mod service_contracts;
pub use service_contracts::{
    EvalError, EvalResult, GuardSyncRequest, GuardSyncRunnerApi, LockfileDependencyEntry,
    LockfileParseApi, LockfileParseResult,
};
#[path = "supply_chain_package_eval/bundle_contracts.rs"]
mod bundle_contracts;
pub use bundle_contracts::{
    CanonicalPackageIdentity, JsSemverApi, ManifestDepsApi, PackageIdentityApi, RiskDetectApi,
    SupplyChainBundleApi, SupplyChainBundleResponse,
};
#[path = "supply_chain_package_eval/runtime_contracts.rs"]
mod runtime_contracts;
pub use runtime_contracts::{
    ConfigLoaderApi, EntitlementRefreshApi, NativeArchiveApi, RegistryDocument,
    RegistryMetadataApi, RestrictedArchiveApi, RestrictedArchiveDownload,
    RestrictedArchiveDownloadResult, RestrictedArchiveFailure, StoreExtrasApi, WorkspaceIoApi,
};
#[path = "supply_chain_package_eval/empty_material.rs"]
mod empty_material;
#[path = "supply_chain_package_eval/evaluation.rs"]
mod evaluation;
pub(crate) use empty_material::{empty_package_material_result, hold_unresolved_package_cwd};
use evaluation::{
    artifact_has_flag, artifact_has_package_material, cache_reusable_cloud_validation_error,
    decision_rank, decision_to_guard_action_variant, guard_action_variant, normalize_package_name,
    parse_evaluation_timestamp, reason_severity, severity_rank_value,
};
pub use evaluation::{
    evaluate_package_request_artifact, EvaluationDraft, SavedPolicyProbe, SupplyChainEvalDeps,
};

#[path = "supply_chain_package_eval/decisions.rs"]
mod decisions;

#[path = "supply_chain_package_eval/package_copy.rs"]
mod package_copy;
use package_copy::{
    also_flagged, evidence_id, fix_command_in, normalize_bundle_action,
    normalize_package_user_copy, package_display_name, result_package_identity,
    should_record_package, with_support_metadata,
};
#[path = "supply_chain_package_eval/finalization.rs"]
mod finalization;
use finalization::finalize_evaluation;
#[path = "supply_chain_package_eval/cloud_failures.rs"]
mod cloud_failures;
use cloud_failures::{
    cloud_fail_closed_decision, cloud_fail_closed_evaluation_full,
    cloud_fallback_requires_reconnect_copy, unidentified_package_decision,
    unidentified_packages_fail_closed,
};
#[path = "supply_chain_package_eval/bundle_evaluation.rs"]
mod bundle_evaluation;
use bundle_evaluation::evaluate_with_bundle;
#[path = "supply_chain_package_eval/advisory_aliases.rs"]
mod advisory_aliases;

#[path = "supply_chain_package_eval/heuristics.rs"]
mod heuristics;
use heuristics::heuristic_result;
#[path = "supply_chain_package_eval/evidence.rs"]
mod evidence;
use evidence::persist_evidence;
#[path = "supply_chain_package_eval/targets.rs"]
mod targets;
#[path = "supply_chain_package_eval/uv_sync_install_set.rs"]
mod uv_sync_install_set;
#[cfg(test)]
#[path = "supply_chain_package_eval/uv_sync_install_set_tests.rs"]
mod uv_sync_install_set_tests;
use targets::{cloud_evaluation_targets, evaluation_targets, sha256_hex};
#[path = "supply_chain_package_eval/target_integrity.rs"]
mod target_integrity;
use target_integrity::{
    bundle_meta, private_package_targets_match_public, public_package_targets_are_self_consistent,
};
#[path = "supply_chain_package_eval/lockfile_evidence.rs"]
mod lockfile_evidence;
use lockfile_evidence::{
    finalize_incomplete_lockfile_evaluation, first_incomplete_lockfile_result,
    lockfile_parse_results, parse_lockfile_text_result,
};
#[path = "supply_chain_package_eval/request_payload.rs"]
mod request_payload;
use request_payload::{build_request_payload, workspace_fingerprint};
#[path = "supply_chain_package_eval/package_resolution.rs"]
mod package_resolution;
/// Range -> concrete registry version, for resident replays of the recorded
/// registry vectors.
pub use package_resolution::registry_resolved_target_version as resolve_registry_target_version;
use package_resolution::{
    exact_version, first_dict_item, hash_paths, lockfile_target_key, npm_source_spec,
    optional_string_map, registry_resolved_target_version, split_namespace_name, stable_hash,
    value_to_plain_string,
};
#[path = "supply_chain_package_eval/bundle_policy.rs"]
mod bundle_policy;
use bundle_policy::{
    bind_resolved_npm_policy_result, dependency_confusion_policy_package_result,
    matching_policy_rule, target_for_resolved_npm_policy_match,
};
#[path = "supply_chain_package_eval/package_results.rs"]
mod package_results;
use package_results::{
    direct_result_base, heuristic_package_result, optional_value, package_target_result,
    target_is_external_https_archive,
};
#[path = "supply_chain_package_eval/bundle_results.rs"]
mod bundle_results;
#[path = "supply_chain_package_eval/bundle_transitive.rs"]
mod bundle_transitive;
#[path = "supply_chain_package_eval/lockfile_direct_copies.rs"]
mod lockfile_direct_copies;
use bundle_transitive::lockfile_dependency_versions;
#[path = "supply_chain_package_eval/archive_dependencies.rs"]
mod archive_dependencies;
use archive_dependencies::external_tarball_dependency_result;
#[path = "supply_chain_package_eval/fallbacks.rs"]
mod fallbacks;
use fallbacks::{
    cloud_fallback_reason, cloud_result_should_defer_to_bundle,
    incomplete_lockfile_fallback_target, lockfile_ecosystem, lockfile_parse_warning_result,
    python_lockfile_version, target_candidate_names,
};
#[path = "supply_chain_package_eval/version_selectors.rs"]
mod version_selectors;
use version_selectors::{direct_lockfile_version, target_versions_from_direct_map};
#[path = "supply_chain_package_eval/manifest_versions.rs"]
mod manifest_versions;
use manifest_versions::{
    manifest_exact_version, requested_specifier_is_range, with_package_reason,
};
#[path = "supply_chain_package_eval/lockfile_helpers.rs"]
mod lockfile_helpers;
use lockfile_helpers::{
    monotonic_seconds, normalized_supply_chain_evaluate_url, safe_dependency_map_result_for_path,
};
#[path = "supply_chain_package_eval/package_lock.rs"]
mod package_lock;

#[path = "supply_chain_package_eval/lockfile_parse.rs"]
mod lockfile_parse;
#[cfg(test)]
#[path = "supply_chain_package_eval/lockfile_parse_tests.rs"]
mod lockfile_parse_tests;
#[path = "supply_chain_package_eval/lockfile_validate.rs"]
mod lockfile_validate;
pub use lockfile_parse::{
    collect_lockfile_parse_results, incomplete_lockfile_result, parse_lockfile_text,
    parse_lockfile_with_budget, LOCKFILE_PARSER_VERSION,
};

#[path = "supply_chain_package_eval/manifest_dependency_targets.rs"]
mod manifest_dependency_targets;

#[path = "supply_chain_package_eval/manifest_dependencies.rs"]
mod manifest_dependencies;

#[path = "supply_chain_package_eval/pnpm_lock.rs"]
mod pnpm_lock;

#[path = "supply_chain_package_eval/yarn_bun_lock.rs"]
mod yarn_bun_lock;

#[path = "supply_chain_package_eval/python_lock.rs"]
mod python_lock;

#[path = "supply_chain_package_eval/source_identity.rs"]
mod source_identity;
use source_identity::{is_git_source_url, FIRST_PARTY_PYPI_PACKAGES};
#[path = "supply_chain_package_eval/local_projects.rs"]
mod local_projects;
use local_projects::{
    local_python_project_path, manifest_package_name, own_package_name, py_partition,
    python_setup_script_looks_suspicious,
};
#[path = "supply_chain_package_eval/package_outcomes.rs"]
mod package_outcomes;
use package_outcomes::{
    homebrew_package_monitor_result, installed_release_reinstall_result,
    local_source_dependency_result, system_package_monitor_result, unknown_package_result,
    unsupported_ecosystem_result,
};
#[path = "supply_chain_package_eval/cloud_packages.rs"]
mod cloud_packages;
#[path = "supply_chain_package_eval/cloud_rule_ids.rs"]
mod cloud_rule_ids;
use cloud_packages::{
    bun_lockfile_binary_fallback_packages, command_uses_alternate_package_index,
    packages_from_cloud_response,
};
use cloud_rule_ids::set_cloud_matched_rule_id;
#[path = "supply_chain_package_eval/local_manifests.rs"]
mod local_manifests;
use local_manifests::{local_package_manifest_result, local_python_build_result};
#[path = "supply_chain_package_eval/go_sources.rs"]
mod go_sources;
use go_sources::{go_replace_result, target_requires_npm_source_review};
#[path = "supply_chain_package_eval/archive_scanning.rs"]
mod archive_scanning;

#[path = "supply_chain_package_eval/registry_install_identity.rs"]
mod registry_install_identity;
use registry_install_identity::{
    lifecycle_scripts_enabled_reason, plain_registry_spec, registry_install_needs_flags,
    registry_selector, script_free_git_free_tree_install, script_free_registry_install,
};
#[path = "supply_chain_package_eval/registry_install_tree.rs"]
mod registry_install_tree;
use registry_install_tree::git_free_install_tree;
#[path = "supply_chain_package_eval/registry_popularity.rs"]
mod registry_popularity;
use registry_popularity::POPULAR_REGISTRY_PACKAGE_FIELD;
#[path = "supply_chain_package_eval/connected_driver.rs"]
mod connected_driver;
#[path = "supply_chain_package_eval/connected_driver_source.rs"]
mod connected_driver_source;
pub use connected_driver::{
    CONNECTED_BROWSER_DRIVERS_KEY, CONNECTED_DRIVER_CODE, DRIVER_VERSION_MISMATCH_CODE,
};
pub use registry_popularity::{
    popular_watched_npm_package, NPM_WEEKLY_DOWNLOADS_BASE_URL, POPULAR_WEEKLY_DOWNLOADS,
};
#[path = "supply_chain_package_eval/fallback_packages.rs"]
mod fallback_packages;
use fallback_packages::{
    fallback_package_results, with_additional_reason_result, with_cloud_auth_reconnect_copy_result,
};
#[path = "supply_chain_package_eval/cloud_transport.rs"]
mod cloud_transport;
use cloud_transport::cloud_http_fail_closed_evaluation_full;
#[path = "supply_chain_package_eval/cloud_evaluation.rs"]
mod cloud_evaluation;
use cloud_evaluation::evaluate_with_cloud;
#[path = "supply_chain_package_eval/saved_policy.rs"]
mod saved_policy;
use saved_policy::{saved_policy_keeps_cached_error, SavedPolicyOutcome};
#[path = "supply_chain_package_eval/cache_reuse.rs"]
mod cache_reuse;
#[path = "supply_chain_package_eval/orchestration.rs"]
mod orchestration;
use orchestration::evaluate_package_request_artifact_uncached;
#[path = "supply_chain_package_eval/blood_findings.rs"]
mod blood_findings;
#[path = "supply_chain_package_eval/source_review.rs"]
mod source_review;
use source_review::evaluate_non_registry_sources;
pub use source_review::{
    blood_update_intent, blood_update_reasons_require_fresh_approval,
    blood_update_requires_fresh_approval,
};
#[path = "supply_chain_package_eval/guard_free_target.rs"]
mod guard_free_target;
#[path = "supply_chain_package_eval/review_triggers.rs"]
mod review_triggers;
use review_triggers::{apply_review_triggers, ReviewTriggers};
#[path = "supply_chain_package_eval/draft_conversion.rs"]
mod draft_conversion;
use draft_conversion::evaluation_to_draft;

use contracts::LOCAL_REVIEW_INSTRUCTION;
