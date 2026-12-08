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

/// Whether the package's only reasons say Guard has no intelligence for it.
/// Any other reason (an advisory, a malware or KEV match, a direct source)
/// keeps the review regardless of popularity.
fn only_unknown_package_reasons(package: &Map<String, Value>) -> bool {
    dict_items(package.get("reasons"))
        .iter()
        .all(|reason| optional_string(reason.get("code")).as_deref() == Some("no_cached_match"))
}
