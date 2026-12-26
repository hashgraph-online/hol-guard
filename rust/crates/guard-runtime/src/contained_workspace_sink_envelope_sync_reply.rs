//! The in-process overlay operation's complete result. A partial or malformed
//! value is not evidence that the workspace changes were settled.

use std::collections::BTreeSet;
use std::path::{Component, PathBuf};

use serde::Deserialize;
use serde_json::Value;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SyncReply {
    pub(super) applied: Vec<PathBuf>,
    pub(super) held: Vec<PathBuf>,
    pub(super) conflicts: Vec<PathBuf>,
    pub(super) failed: Vec<PathBuf>,
    pub(super) pending: Vec<PathBuf>,
    pub(super) leftover: Vec<PathBuf>,
    pub(super) incomplete: bool,
}

impl SyncReply {
    pub(super) fn decode(value: Value) -> Option<Self> {
        let reply: Self = serde_json::from_value(value).ok()?;
        // Only named, distinct, relative paths can be offered to the undo
        // journal or the subsequent apply operation. The other lists report
        // outstanding work and must be present even when they are empty.
        let mut seen = BTreeSet::new();
        if reply.applied.iter().any(|path| {
            path.as_os_str().is_empty()
                || !path
                    .components()
                    .all(|part| matches!(part, Component::Normal(_)))
                || !seen.insert(path)
        }) {
            return None;
        }
        Some(reply)
    }

    /// The apply response may report only paths the preceding check approved.
    /// An invalid receipt cannot narrow a previously published undo record.
    pub(super) fn applied_was_checked(&self, checked: &Self) -> bool {
        let allowed: BTreeSet<_> = checked.applied.iter().collect();
        self.applied.iter().all(|path| allowed.contains(path))
    }

    /// A finished conformance probe may dispose only its own intentionally
    /// held synthetic files, never unexpected or uncertain workspace effects.
    pub(super) fn only_probe_paths(
        &self,
        synced: &std::path::Path,
        held: &std::path::Path,
    ) -> bool {
        !self.incomplete
            && self.applied.as_slice() == [synced.to_path_buf()]
            && !self.held.is_empty()
            && self.held.iter().chain(&self.pending).all(|path| {
                // A prefix match alone accepts `probe-held/../victim`, which
                // names a file outside the probe directory.
                path.starts_with(held)
                    && path
                        .components()
                        .all(|part| matches!(part, Component::Normal(_)))
            })
            && self.conflicts.is_empty()
            && self.failed.is_empty()
            && self.leftover.is_empty()
    }

    /// Account for every unresolved category. Only an explicit complete,
    /// empty result can be used as evidence of no waiting changes.
    pub(super) fn waiting(&self) -> Option<usize> {
        if self.incomplete {
            return None;
        }
        self.held
            .len()
            .checked_add(self.conflicts.len())?
            .checked_add(self.failed.len())?
            .checked_add(self.pending.len())
    }
}

/// Sticky uncertainty prevents another apply after a malformed or
/// interrupted settlement. A later empty reply cannot erase that fact.
#[derive(Default)]
pub(super) struct SyncProgress {
    pub(super) leftover: BTreeSet<PathBuf>,
    unverified: bool,
}

impl SyncProgress {
    pub(super) fn can_sync(&self) -> bool {
        !self.unverified
    }

    pub(super) fn mark_unverified(&mut self) {
        self.unverified = true;
    }

    pub(super) fn read_reply(&mut self, value: Value) -> Option<SyncReply> {
        if !self.can_sync() {
            return None;
        }
        let Some(reply) = SyncReply::decode(value) else {
            self.mark_unverified();
            return None;
        };
        self.leftover.extend(reply.leftover.iter().cloned());
        Some(reply)
    }

    pub(super) fn require_complete(&mut self, reply: &SyncReply) -> bool {
        let complete = reply.waiting().is_some();
        if !complete {
            self.mark_unverified();
        }
        complete
    }

    pub(super) fn require_checked_subset(
        &mut self,
        checked: &SyncReply,
        settled: &SyncReply,
    ) -> bool {
        let subset = settled.applied_was_checked(checked);
        if !subset {
            self.mark_unverified();
        }
        subset
    }

    /// Only a complete receipt of checked paths may narrow the published
    /// undo record. A partial list is evidence of possible changes, not an
    /// authorization to discard earlier saved state.
    pub(super) fn may_narrow_undo(&mut self, checked: &SyncReply, settled: &SyncReply) -> bool {
        self.can_sync()
            && self.require_checked_subset(checked, settled)
            && self.require_complete(settled)
    }

    pub(super) fn final_waiting(&self, waiting: Option<usize>) -> Option<usize> {
        if !self.can_sync() {
            return None;
        }
        waiting?.checked_add(self.leftover.len())
    }
}

#[cfg(test)]
#[path = "contained_workspace_sink_envelope_sync_reply_tests.rs"]
mod tests;
