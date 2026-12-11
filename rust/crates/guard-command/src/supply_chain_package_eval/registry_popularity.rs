//! The popularity half of the package review rule.
//!
//! An install pauses for review when its version has a known vulnerability or
//! malware finding, or when the package is not yet widely used. A package Guard
//! holds no intelligence for is otherwise only recorded, and an npm install
//! that can run lifecycle scripts used to keep its review for that reason
//! alone. This module answers the popularity question from npm's public
//! download counts, so a widely used package with no risk finding can continue
//! while a little-used one (a typosquat, a fresh upload) still pauses.
//!
//! Every failure keeps the review: an unreachable endpoint, an error body, a
//! count for a different package, or a package outside npm.

use super::package_resolution::quote_registry_path_segment;
use super::*;

/// Weekly npm downloads at or above which a package counts as widely used.
/// Guard Cloud treats `downloadsLastWeek <= 10_000` as a low-popularity risk
/// signal; this uses the same cutoff so local and Cloud verdicts agree.
pub const POPULAR_WEEKLY_DOWNLOADS: u64 = 10_000;

/// Package field marking a watched npm package whose weekly downloads reach
/// [`POPULAR_WEEKLY_DOWNLOADS`].
pub(crate) const POPULAR_REGISTRY_PACKAGE_FIELD: &str = "popularRegistryPackage";

/// npm's public download-count endpoint for the last full week.
pub const NPM_WEEKLY_DOWNLOADS_BASE_URL: &str = "https://api.npmjs.org/downloads/point/last-week";

/// The last-week download-count URL for an npm package name.
pub(super) fn npm_weekly_downloads_url(package_name: &str) -> String {
    format!(
        "{}/{}",
        NPM_WEEKLY_DOWNLOADS_BASE_URL,
        quote_registry_path_segment(package_name)
    )
}

/// Weekly downloads npm reports for exactly `package_name`, or `None` when
/// the count is unavailable or names another package.
pub(super) fn npm_weekly_downloads(
    deps: &SupplyChainEvalDeps<'_>,
    package_name: &str,
) -> Option<u64> {
    let document = deps
        .registry
        .fetch_registry_metadata(&npm_weekly_downloads_url(package_name), "application/json")?;
    if document.object.get("package").and_then(Value::as_str) != Some(package_name) {
        return None;
    }
    document.object.get("downloads")?.as_u64()
}

/// Whether an npm package Guard only watches is widely used. Only a plain
/// registry install from the default registry qualifies, because the count
/// describes the public npm package of that name and nothing else.
pub fn popular_watched_npm_package(
    deps: &SupplyChainEvalDeps<'_>,
    target: &Map<String, Value>,
    package: &Map<String, Value>,
) -> bool {
    if optional_string(package.get("decision")).as_deref() != Some("monitor")
        || optional_string(target.get("ecosystem")).as_deref() != Some("npm")
        || registry_selector(target).is_none()
        || !only_unknown_package_reasons(package)
    {
        return false;
    }
    let Some(name) = optional_string(target.get("name")) else {
        return false;
    };
    let package_name = match optional_string(target.get("namespace")) {
        Some(namespace) => format!("{namespace}/{name}"),
        None => name,
    };
    npm_weekly_downloads(deps, &package_name)
        .is_some_and(|downloads| downloads >= POPULAR_WEEKLY_DOWNLOADS)
}

/// Recompute the popularity exception after current policy has settled the
/// request. A cached marker is never sufficient: the cwd, registry files,
/// and user's review settings may have changed since the prior evaluation.
pub(super) fn apply_final_popularity(
    deps: &SupplyChainEvalDeps<'_>,
    artifact: &GuardArtifact,
    workspace_dir: Option<&Path>,
    triggers: Option<&ReviewTriggers>,
    result: &mut PackageEvalResult,
) {
    for package in &mut result.packages {
        package.remove(POPULAR_REGISTRY_PACKAGE_FIELD);
    }
    if result.decision != "monitor"
        || !matches!(result.enforcement.as_str(), "free_local" | "local_fallback")
        || !triggers.is_some_and(|triggers| {
            // The default package-script action is a warning, which is quieter
            // than a review. Only a setting that asks or blocks holds the
            // install; package-unknown still has to be a plain watch.
            triggers.decision(super::review_triggers::PACKAGE_UNKNOWN) == "monitor"
                && decision_rank(triggers.decision("package_script")) < decision_rank("ask")
        })
        || result.reasons.is_empty()
        || !result
            .reasons
            .iter()
            .all(|reason| reason.get("code").and_then(Value::as_str) == Some("no_cached_match"))
        || !registry_install_identity::registry_install_candidate(artifact, workspace_dir)
    {
        return;
    }
    let Some(directories) =
        registry_install_identity::registry_project_directories(artifact, workspace_dir)
    else {
        return;
    };
    if !registry_install_tree::public_registry_project_sources(&directories) {
        return;
    }
    // Only explicitly requested registry packages qualify. A matching
    // result must represent exactly that target, not an alias or another
    // selector of the same package.
    let targets = super::targets::targets_from_artifact(artifact);
    if targets.is_empty()
        || targets.iter().any(|target| {
            registry_selector(target).is_none()
                || optional_string(target.get("ecosystem")).as_deref() != Some("npm")
        })
    {
        return;
    }
    for package in &mut result.packages {
        if package.get("direct") != Some(&Value::Bool(true))
            || package.get("scriptFreeRegistryInstall") == Some(&Value::Bool(true))
        {
            continue;
        }
        let mut matches = targets.iter().filter(|target| {
            ["name", "namespace", "ecosystem"]
                .iter()
                .all(|key| target.get(*key) == package.get(*key))
                && optional_string(package.get("requestedVersion"))
                    == optional_string(target.get("range"))
                        .or_else(|| optional_string(target.get("version")))
        });
        let Some(target) = matches.next() else {
            continue;
        };
        if matches.next().is_none() && popular_watched_npm_package(deps, target, package) {
            package.insert(POPULAR_REGISTRY_PACKAGE_FIELD.to_owned(), Value::Bool(true));
        }
    }
}

/// Whether the package's only reasons say Guard has no intelligence for it.
/// Any other reason (an advisory, a malware or KEV match, a direct source)
/// keeps the review regardless of popularity.
fn only_unknown_package_reasons(package: &Map<String, Value>) -> bool {
    package
        .get("reasons")
        .and_then(Value::as_array)
        .is_some_and(|reasons| {
            !reasons.is_empty()
                && reasons.iter().all(|reason| {
                    reason.get("code").and_then(Value::as_str) == Some("no_cached_match")
                })
        })
}
