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
//! A session keeps its feed while it is open, and the feed reads the cached
//! bundle again at most every [`REFRESH`], so a bundle cached after the
//! session opened is refusing within that time. A read that fails keeps the
//! refusals it already had; only a store that holds no bundle drops them.
//!
//! The feed can only refuse. No bundle, an unreadable one, or one with no
//! entry for a package changes nothing: the broker's own rules still hold
//! every package that no pin, first-party name or clean verdict passes.

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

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
/// How long a read of the cached bundle stands before the feed reads again.
pub(crate) const REFRESH: Duration = Duration::from_secs(2);

/// The workspace's lockfile pins, the saved package verdicts and the live
/// supply-chain feed. A lockfile or cache that cannot be read adds nothing,
/// so its packages are held rather than passed.
pub(crate) fn packages(guard_home: &Path, workspace: &Path) -> Arc<Packages> {
    let mut packages = Packages::new(DEFAULT_MIN_RELEASE_AGE);
    registry_pins::load(workspace, guard_home, &mut packages);
    packages.advise(Arc::new(Live::new(guard_home)));
    Arc::new(packages)
}

/// What one read of the store found.
enum Read {
    /// The store holds no bundle.
    Absent,
    /// The store could not be read this time, or holds a bundle that does
    /// not parse.
    Failed,
    Bundle(Box<SupplyChainBundleResponse>),
}

fn read(guard_home: &Path) -> Read {
    let store = guard_home.join("guard.db");
    if !store.is_file() {
        return Read::Absent;
    }
    let Ok(connection) = Connection::open_with_flags(
        &store,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    ) else {
        return Read::Failed;
    };
    if connection.busy_timeout(BUSY).is_err() {
        return Read::Failed;
    }
    match crate::supply_chain_bundle_cache_op::cached_bundle(&connection) {
        Ok(Value::Null) => Read::Absent,
        Ok(bundle) => response(&bundle).map_or(Read::Failed, |found| Read::Bundle(Box::new(found))),
        Err(_) => Read::Failed,
    }
}

fn response(bundle: &Value) -> Option<SupplyChainBundleResponse> {
    let bundle = SupplyChainBundle::from_dict(bundle.as_object()?).ok()?;
    Some(SupplyChainBundleResponse {
        bundle,
        ..SupplyChainBundleResponse::default()
    })
}

/// The feed a cached `bundle` value gives, read once.
#[cfg(test)]
pub(crate) fn from_bundle(bundle: &Value) -> Option<Arc<dyn Advisories>> {
    Some(Arc::new(Snapshot(response(bundle)?)))
}

/// A feed that reads the cached bundle again once its last read is older
/// than [`REFRESH`].
struct Live {
    guard_home: std::path::PathBuf,
    state: Mutex<(Option<Instant>, Option<Snapshot>)>,
}

impl Live {
    /// The feed, with its first read done now: the session opens it before
    /// it takes the hub lock.
    fn new(guard_home: &Path) -> Self {
        let live = Self {
            guard_home: guard_home.to_path_buf(),
            state: Mutex::new((None, None)),
        };
        if let Ok(mut state) = live.state.lock() {
            live.refresh(&mut state, Instant::now());
        }
        live
    }

    fn refresh(&self, state: &mut (Option<Instant>, Option<Snapshot>), now: Instant) {
        match read(&self.guard_home) {
            Read::Absent => state.1 = None,
            Read::Failed => {}
            Read::Bundle(found) => state.1 = Some(Snapshot(*found)),
        }
        state.0 = Some(now);
    }
}

impl Advisories for Live {
    /// A poisoned lock refuses: the feed fails closed.
    fn refuses(&self, artifact: &Artifact) -> bool {
        let Ok(mut state) = self.state.lock() else {
            return true;
        };
        let now = Instant::now();
        if state.0.is_none_or(|at| now.duration_since(at) >= REFRESH) {
            self.refresh(&mut state, now);
        }
        state
            .1
            .as_ref()
            .is_some_and(|snapshot| snapshot.refuses(artifact))
    }
}

struct Snapshot(SupplyChainBundleResponse);

impl Snapshot {
    fn blocks(&self, name: &str, version: &str, ecosystem: &str) -> bool {
        evaluate_cached_supply_chain_bundle(&self.0, name, Some(version), Some(ecosystem), None)
            .action
            == "block"
    }
}

impl Advisories for Snapshot {
    fn refuses(&self, artifact: &Artifact) -> bool {
        let ecosystem = match artifact.ecosystem {
            Ecosystem::Npm => "npm",
            Ecosystem::PyPi => "pypi",
        };
        if self.blocks(&artifact.name, &artifact.version, ecosystem) {
            return true;
        }
        if artifact.ecosystem != Ecosystem::PyPi {
            return false;
        }
        // The broker names a PyPI release by its normalized version (`1.0.0`
        // is `1`), and the bundle keeps each version as written. Each other
        // spelling of the same release is asked on its own, so a warning
        // written one way never hides a block written another.
        let mut spellings: Vec<&str> = self
            .0
            .bundle
            .packages
            .iter()
            .filter(|package| package.ecosystem.eq_ignore_ascii_case("pypi"))
            .map(|package| package.version.as_str())
            .filter(|version| *version != artifact.version)
            .filter(|version| {
                guard_egress_broker::python_version(version).as_deref()
                    == Some(artifact.version.as_str())
            })
            .collect();
        spellings.sort_unstable();
        spellings.dedup();
        spellings
            .into_iter()
            .any(|version| self.blocks(&artifact.name, version, ecosystem))
    }
}

#[cfg(test)]
#[path = "guard_store_egress_package_feed_tests.rs"]
mod tests;
