//! Configuration directories' lifecycle locks, taken inside an owner that
//! already holds its Guard home: `codex_install_transaction` entered under an
//! owner this thread holds.
//!
//! A directory is locked unless the caller already holds it under a lease
//! (`HeldDirectory`). Once the locks are held the owner refuses a pending
//! runtime transition and recovers an interrupted hook publication, journaled
//! under it, before the work runs.

use std::path::Path;
use std::time::{Duration, Instant};

use serde_json::Value;

use super::lease;
use super::lock_files::{configuration_identity, lifecycle_lock_path};
use super::owned::{pending, recover, Owner};
use super::owned_locks::{lock_directory, Failure, Limit, LIFECYCLE_DEADLINE};
use super::Budget;

const LOCK_INVALID: &str = "codex_lifecycle_lock_invalid: lifecycle lock changed during ownership";

/// A configuration directory the caller's process already holds, named by its
/// lock identity, with the lease that holds it.
pub(crate) struct HeldDirectory {
    identity: String,
    lease: String,
}

impl HeldDirectory {
    /// The directories a request names under `held_dirs`, each
    /// `{identity, lease}`.
    pub(crate) fn parse(value: Option<&Value>) -> Option<Vec<Self>> {
        let Some(items) = value else {
            return Some(Vec::new());
        };
        if items.is_null() {
            return Some(Vec::new());
        }
        items
            .as_array()?
            .iter()
            .map(|item| {
                Some(Self {
                    identity: item.get("identity")?.as_str()?.to_owned(),
                    lease: item.get("lease")?.as_str()?.to_owned(),
                })
            })
            .collect()
    }

    /// Check that a borrowed lease still holds this directory's lock file.
    pub(crate) fn holds(directory: &Path, held: &[Self]) -> Result<bool, Failure> {
        Self::holds_identity(&configuration_identity(directory), held)
    }

    pub(crate) fn require(
        directory: &Path,
        held: &[Self],
        deadline: Instant,
    ) -> Result<(), Failure> {
        if !Self::holds(directory, held)? {
            return Err(Failure::Runtime(LOCK_INVALID.to_owned()));
        }
        if Instant::now() >= deadline {
            return Err(Failure::Timeout(LIFECYCLE_DEADLINE));
        }
        Ok(())
    }

    fn holds_identity(identity: &str, held: &[Self]) -> Result<bool, Failure> {
        let Some(known) = held.iter().find(|held| held.identity == identity) else {
            return Ok(false);
        };
        if !lifecycle_lock_path(identity)
            .ok()
            .is_some_and(|path| lease::held_at(&known.lease, &path))
        {
            return Err(Failure::Runtime(LOCK_INVALID.to_owned()));
        }
        Ok(true)
    }
}

/// Run `work` as `owner`, holding the lifecycle lock of each of `directories`:
/// the caller's own where `held` names it, else one taken here within `wait`.
pub(crate) fn within<T>(
    owner: &mut Owner,
    budget: &Budget,
    directories: &[&Path],
    held: &[HeldDirectory],
    wait: Duration,
    work: impl FnOnce(&mut Owner) -> Result<T, Failure>,
) -> Result<T, Failure> {
    with_lifecycle_locks(owner, directories, held, Instant::now() + wait, |owner| {
        recover(owner, budget)?;
        work(owner)
    })
}

/// Admit work under lifecycle locks without recovering Codex's publication.
pub(crate) fn with_lifecycle_locks<T>(
    owner: &mut Owner,
    directories: &[&Path],
    held: &[HeldDirectory],
    deadline: Instant,
    work: impl FnOnce(&mut Owner) -> Result<T, Failure>,
) -> Result<T, Failure> {
    let mut locks = Vec::new();
    let mut seen: Vec<String> = Vec::new();
    for directory in directories {
        let identity = configuration_identity(directory);
        if seen.contains(&identity) {
            continue;
        }
        if owner.holds(&identity) {
            seen.push(identity);
            continue;
        }
        if !HeldDirectory::holds_identity(&identity, held)? {
            locks.push(lock_directory(
                directory,
                Limit::Until(deadline),
                Some(deadline),
            )?);
        }
        // A lock that woke just after the shared deadline is not used.
        if Instant::now() >= deadline {
            return Err(Failure::Timeout(LIFECYCLE_DEADLINE));
        }
        seen.push(identity);
    }
    if pending(owner.guard_home()) {
        return Err(Failure::Transition("pending_transition"));
    }
    work(owner)
}
