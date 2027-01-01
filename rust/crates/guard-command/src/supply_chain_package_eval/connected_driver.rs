//! A browser driver the person connected through Guard's connect flow.
//!
//! `hol-guard browser connect` writes an MCP server entry that starts a
//! driver package at one exact version, and records that package and version
//! in the Guard store once the person confirms the entry. The AI tool then
//! starts the driver itself (`npx -y <package>@<version>`), and Guard's
//! package policy reads that launch as a remote package execution. A browser
//! driver starts processes (the browser), so Guard Cloud's package signals
//! rate it medium and the launch was held for approval right after the
//! person had connected it.
//!
//! The record is the approval: a launch of exactly the recorded package and
//! version, plain from the public registry, whose only findings are "no
//! intelligence yet" or a low or medium package-signal rating, is allowed.
//! Every other launch keeps its review: a different version, a floating tag
//! such as `latest`, a range, an alias or a source URL, a look-alike name, a
//! published advisory, a malware or KEV match, a workspace rule, a high
//! rating, another package in the same launch, or a registry other than the
//! public one (see `connected_driver_source`). When the package is a
//! connected driver but the version is not the one connected, the review
//! says so first.

use super::connected_driver_source::{source_gap, LaunchSource};
use super::registry_install_identity::registry_selector;
use super::review_triggers::refinalize;
use super::targets::targets_from_artifact;
use super::*;

/// The `sync_state` key the connect flow records connected drivers under.
pub const CONNECTED_BROWSER_DRIVERS_KEY: &str = "browser.connected_drivers";
/// The reason a launch of a connected driver at another version carries.
pub const DRIVER_VERSION_MISMATCH_CODE: &str = "browser_driver_version_mismatch";
/// The reason an allowed launch of a connected driver version carries.
pub const CONNECTED_DRIVER_CODE: &str = "connected_browser_driver";
const DRIVER_VERSION_MISMATCH_MESSAGE: &str = "This is not the driver version you connected.";
const CONNECTED_DRIVER_MESSAGE: &str =
    "You connected this browser driver version through HOL Guard.";
/// Package-signal ratings the connect approval covers. A high or critical
/// rating keeps the review.
const VOUCHED_SIGNAL_SEVERITIES: [&str; 2] = ["low", "medium"];

/// One connected driver: an npm package and the exact version connected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ConnectedDriver {
    pub(crate) package: String,
    pub(crate) version: String,
}

/// The drivers recorded in a `sync_state` payload. A payload that is missing
/// or malformed records none, so every launch keeps its review.
pub(crate) fn connected_drivers(payload: Option<&Value>) -> Vec<ConnectedDriver> {
    let Some(drivers) = payload
        .and_then(|payload| payload.get("drivers"))
        .and_then(Value::as_array)
    else {
        return Vec::new();
    };
    drivers
        .iter()
        .filter_map(|driver| {
            if driver.get("ecosystem").and_then(Value::as_str) != Some("npm") {
                return None;
            }
            let package = driver.get("package").and_then(Value::as_str)?.trim();
            let version = driver.get("version").and_then(Value::as_str)?.trim();
            (!package.is_empty() && !version.is_empty()).then(|| ConnectedDriver {
                package: package.to_owned(),
                version: version.to_owned(),
            })
        })
        .collect()
}

/// Read the recorded drivers from the store and apply them to `result`.
pub(super) fn apply_connected_drivers(
    deps: &SupplyChainEvalDeps<'_>,
    store: &dyn SupplyChainStore,
    artifact: &GuardArtifact,
    workspace_dir: Option<&Path>,
    mut result: PackageEvalResult,
) -> PackageEvalResult {
    let payload = store.get_sync_payload(CONNECTED_BROWSER_DRIVERS_KEY);
    let source = LaunchSource::for_artifact(artifact, workspace_dir);
    let drivers = connected_drivers(payload.as_ref());
    match settle_connected_drivers(&drivers, artifact, &source, &mut result) {
        Some(decision) => refinalize(deps, artifact, result, decision),
        None => result,
    }
}

/// Apply the connected drivers to `result`. Returns the decision to rebuild
/// the evaluation's copy and action with, or `None` when nothing changed.
pub(crate) fn settle_connected_drivers(
    drivers: &[ConnectedDriver],
    artifact: &GuardArtifact,
    source: &LaunchSource,
    result: &mut PackageEvalResult,
) -> Option<String> {
    if drivers.is_empty()
        || optional_string(artifact.metadata.get("intent_kind")).as_deref() != Some("execute")
    {
        return None;
    }
    let targets = targets_from_artifact(artifact);
    let named: Vec<&Map<String, Value>> = targets
        .iter()
        .filter(|target| names_driver(drivers, target))
        .collect();
    if named.is_empty() || decision_rank(&result.decision) < decision_rank("ask") {
        return None;
    }
    let mismatched: Vec<&Map<String, Value>> = named
        .iter()
        .copied()
        .filter(|target| !is_connected_version(target, drivers))
        .collect();
    if !mismatched.is_empty() {
        note_first(&mut result.reasons, mismatch_reason());
        for package in &mut result.packages {
            if mismatched
                .iter()
                .any(|target| same_package(target, package))
            {
                let mut reasons = dict_items(package.get("reasons"));
                note_first(&mut reasons, mismatch_reason());
                package.insert("reasons".to_owned(), reasons_value(reasons));
            }
        }
        return Some(result.decision.clone());
    }
    // The version is the connected one. Another package in the launch, or
    // another registry, is not what the person connected: the review stays
    // as it was, without saying the version is wrong.
    if targets.len() != 1 || source_gap(artifact, source).is_some() {
        return None;
    }
    let target = named[0];
    let vouched = result.decision != "block"
        && !result.packages.is_empty()
        && result.packages.iter().all(|package| {
            same_package(target, package)
                && decision_rank(&decision_of(package)) < decision_rank("block")
                && all_vouched(&dict_items(package.get("reasons")))
        })
        && result.reasons.iter().all(|reason| {
            vouched_reason(reason)
                || optional_string(reason.get("code")).as_deref() == Some("current_package_policy")
        });
    if !vouched {
        return None;
    }
    for package in &mut result.packages {
        let mut reasons = dict_items(package.get("reasons"));
        for reason in &mut reasons {
            reason.insert("severity".to_owned(), Value::String("low".to_owned()));
        }
        note_first(&mut reasons, connected_reason());
        package.insert("decision".to_owned(), Value::String("allow".to_owned()));
        package.insert("reasons".to_owned(), reasons_value(reasons));
    }
    result.reasons.clear();
    Some("allow".to_owned())
}

/// The npm package name a launch target names, as npm spells it. npm package
/// names are lowercase; any other spelling is not the package connected.
fn target_package(target: &Map<String, Value>) -> Option<String> {
    if optional_string(target.get("ecosystem")).as_deref() != Some("npm") {
        return None;
    }
    optional_string(target.get("package_name")).map(|name| name.trim().to_owned())
}

/// Whether the target names a connected driver package, at any version.
fn names_driver(drivers: &[ConnectedDriver], target: &Map<String, Value>) -> bool {
    target_package(target).is_some_and(|name| drivers.iter().any(|d| d.package == name))
}

/// Whether the target is a plain registry spec naming a version connected for
/// its package. A range, a dist-tag, an alias or a source URL is not, even
/// when it would resolve to the same version today.
fn is_connected_version(target: &Map<String, Value>, drivers: &[ConnectedDriver]) -> bool {
    let (Some(name), Some(version)) = (
        target_package(target),
        optional_string(target.get("version")),
    ) else {
        return false;
    };
    registry_selector(target).is_some()
        && optional_string(target.get("range")).is_none()
        && drivers
            .iter()
            .any(|driver| driver.package == name && driver.version == version)
}

/// Whether a package result is the launch target itself.
fn same_package(target: &Map<String, Value>, package: &Map<String, Value>) -> bool {
    ["name", "namespace", "ecosystem"]
        .iter()
        .all(|key| target.get(*key) == package.get(*key))
}

fn all_vouched(reasons: &[Map<String, Value>]) -> bool {
    !reasons.is_empty() && reasons.iter().all(vouched_reason)
}

/// A finding the connect approval covers: no intelligence yet, or a low or
/// medium rating from package signals that is not a published advisory.
fn vouched_reason(reason: &Map<String, Value>) -> bool {
    match optional_string(reason.get("code")).as_deref() {
        Some("no_cached_match") => true,
        Some("package_signal_severity") => {
            optional_string(reason.get("source")).as_deref() == Some("package_signals")
                && optional_string(reason.get("severity"))
                    .is_some_and(|severity| VOUCHED_SIGNAL_SEVERITIES.contains(&severity.as_str()))
        }
        _ => false,
    }
}

fn decision_of(package: &Map<String, Value>) -> String {
    optional_string(package.get("decision")).unwrap_or_else(|| "monitor".to_owned())
}

fn reasons_value(reasons: Vec<Map<String, Value>>) -> Value {
    Value::Array(reasons.into_iter().map(Value::Object).collect())
}

/// Put `reason` first, once.
fn note_first(reasons: &mut Vec<Map<String, Value>>, reason: Map<String, Value>) {
    let code = reason.get("code").cloned();
    reasons.retain(|existing| existing.get("code") != code.as_ref());
    reasons.insert(0, reason);
}

fn mismatch_reason() -> Map<String, Value> {
    guard_local_reason(
        DRIVER_VERSION_MISMATCH_CODE,
        DRIVER_VERSION_MISMATCH_MESSAGE,
        "medium",
    )
}

fn connected_reason() -> Map<String, Value> {
    guard_local_reason(CONNECTED_DRIVER_CODE, CONNECTED_DRIVER_MESSAGE, "low")
}

fn guard_local_reason(code: &str, message: &str, severity: &str) -> Map<String, Value> {
    let mut reason = Map::new();
    reason.insert("code".to_owned(), Value::String(code.to_owned()));
    reason.insert("message".to_owned(), Value::String(message.to_owned()));
    reason.insert("severity".to_owned(), Value::String(severity.to_owned()));
    reason.insert("source".to_owned(), Value::String("guard-local".to_owned()));
    reason
}

#[cfg(test)]
#[path = "connected_driver_tests.rs"]
mod tests;
