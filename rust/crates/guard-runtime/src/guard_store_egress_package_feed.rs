//! The supply-chain feed a session's package verdicts consult (GSB-T182,
//! GSB-T183).
//!
//! When a session opens with package verdicts on, the resident reads the
//! signed supply-chain bundle it last verified and cached for the signed-in
//! workspace, and the broker refuses any artifact that bundle blocks. The
//! broker asks the same question the hook route asks
//! (`evaluate_cached_supply_chain_bundle`), so a package the hook route
//! blocks is blocked at fetch as well, and a person's answer to the held
//! review can never release it.
//!
//! The feed can only refuse. No bundle, an unreadable one, or one with no
//! entry for a package changes nothing: the broker's own rules still hold
//! every package that no pin, first-party name or clean verdict passes.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use guard_command::supply_chain_bundle::{
    evaluate_cached_supply_chain_bundle, SupplyChainBundle, SupplyChainBundleResponse,
};
use guard_egress_broker::registry_pins;
use guard_egress_broker::registry_verdict::{
    Advisories, Artifact, Ecosystem, Packages, DEFAULT_MIN_RELEASE_AGE,
};
use rusqlite::{Connection, OpenFlags};
use serde_json::Value;

const BUSY: Duration = Duration::from_millis(250);

/// The workspace's lockfile pins, the saved package verdicts and the cached
/// supply-chain feed, read once when the session opens. A lockfile, cache
/// or bundle that cannot be read adds nothing, so its packages are held
/// rather than passed.
pub(crate) fn packages(guard_home: &Path, workspace: &Path) -> Arc<Packages> {
    let mut packages = Packages::new(DEFAULT_MIN_RELEASE_AGE);
    registry_pins::load(workspace, guard_home, &mut packages);
    if let Some(feed) = load(guard_home) {
        packages.advise(feed);
    }
    Arc::new(packages)
}

/// The cached bundle as an advisory feed, or `None` when there is none.
pub(crate) fn load(guard_home: &Path) -> Option<Arc<dyn Advisories>> {
    let store = guard_home.join("guard.db");
    if !store.is_file() {
        return None;
    }
    let connection = Connection::open_with_flags(
        &store,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .ok()?;
    connection.busy_timeout(BUSY).ok()?;
    from_bundle(&crate::supply_chain_bundle_cache_op::cached_bundle(&connection).ok()?)
}

/// The feed a cached `bundle` value gives.
pub(crate) fn from_bundle(bundle: &Value) -> Option<Arc<dyn Advisories>> {
    let mut bundle = SupplyChainBundle::from_dict(bundle.as_object()?).ok()?;
    // The broker names a PyPI release by its normalized version (`1.0.0` is
    // `1`), so the bundle's PyPI versions are read the same way. A version
    // that does not parse stays as written.
    for package in &mut bundle.packages {
        if package.ecosystem.eq_ignore_ascii_case("pypi") {
            if let Some(normalized) = guard_egress_broker::python_version(&package.version) {
                package.version = normalized;
            }
        }
    }
    Some(Arc::new(Feed(SupplyChainBundleResponse {
        bundle,
        ..SupplyChainBundleResponse::default()
    })))
}

struct Feed(SupplyChainBundleResponse);

impl Advisories for Feed {
    fn refuses(&self, artifact: &Artifact) -> bool {
        let ecosystem = match artifact.ecosystem {
            Ecosystem::Npm => "npm",
            Ecosystem::PyPi => "pypi",
        };
        evaluate_cached_supply_chain_bundle(
            &self.0,
            &artifact.name,
            Some(&artifact.version),
            Some(ecosystem),
            None,
        )
        .action
            == "block"
    }
}

#[cfg(test)]
#[path = "guard_store_egress_package_feed_tests.rs"]
mod tests;
