//! Expiry and disk pressure.
//!
//! Calls older than the age limit expire. Then, while the journal holds more
//! than the size limit, the oldest session expires whole. Records that share
//! a group expire together. When the journal's
//! volume runs short of free space, capture keeps nothing new until expiry
//! has made room; a change that still cannot be kept is held.
//!
//! Expiry yields to every run and restore in progress: it removes nothing
//! while one holds a pin on the journal. With no pin held, it also removes
//! the staging directories writers that died left behind.

use std::collections::HashSet;
use std::time::Duration;

use crate::record::CallRecord;
use crate::store::{now_secs, Journal};
use crate::{JournalError, Limit, Result};

/// Journal-wide limits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Retention {
    pub max_bytes: u64,
    pub max_age: Duration,
    /// Free space the journal's volume must keep for a capture to start.
    pub min_free: u64,
}

impl Default for Retention {
    fn default() -> Self {
        Self {
            max_bytes: 4 << 30,
            max_age: Duration::from_secs(14 * 24 * 60 * 60),
            min_free: 2 << 30,
        }
    }
}

/// What an expiry pass removed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Expired {
    pub calls: usize,
    pub bytes: u64,
}

/// How long a run waits for the folders earlier runs left behind. A process
/// that ends right after its run leaves most of a large tree, and the next run
/// would otherwise pay for all of it before it starts.
const LEFTOVER_WAIT: Duration = Duration::from_millis(250);

/// Expires by age, then by size, oldest session first.
pub fn expire(journal: &Journal, retention: Retention) -> Result<Expired> {
    expire_at(journal, retention, now_secs())
}

pub(crate) fn expire_at(journal: &Journal, retention: Retention, now: u64) -> Result<Expired> {
    let mut expired = Expired::default();
    let Some(sweep) = journal.try_sweep()? else {
        return Ok(expired);
    };
    let unfinished_retirements = journal.remove_staging(&sweep, LEFTOVER_WAIT)?;
    let cutoff = now.saturating_sub(retention.max_age.as_secs());
    let marked = journal.expired_groups()?;
    let sessions = journal.sessions_with(&HashSet::new())?;
    // The records one restore or one contained command writes share a group
    // and expire together, so a surviving member never restores only part
    // of what the group changed. A group is marked before any member goes,
    // and readers leave a marked group out, so a removal that stops part
    // way hides the rest of the group until the next expiry removes it.
    let mut gone: HashSet<&str> = HashSet::new();
    for record in sessions.iter().flat_map(|session| &session.calls) {
        let Some(group) = record.group.as_deref() else {
            continue;
        };
        if record.created_at < cutoff || marked.contains(&crate::expiring::marker(group)) {
            gone.insert(group);
        }
    }
    for group in &gone {
        journal.expire_group(&sweep, group)?;
    }
    let mut kept = Vec::new();
    for session in &sessions {
        let mut calls = Vec::new();
        for record in &session.calls {
            if record.created_at < cutoff || in_group(record, &gone) {
                remove(journal, &session.digest, record, &mut expired)?;
            } else {
                calls.push(record);
            }
        }
        if !calls.is_empty() {
            kept.push((&session.digest, calls));
        }
    }
    let mut total: u64 = kept
        .iter()
        .flat_map(|(_, calls)| calls)
        .map(|record| record.total_bytes())
        .sum();
    let mut shed: HashSet<&str> = HashSet::new();
    let mut spared = Vec::new();
    for (digest, calls) in &kept {
        if total <= retention.max_bytes {
            spared.push((digest, calls));
            continue;
        }
        for record in calls {
            if let Some(group) = record.group.as_deref() {
                if shed.insert(group) {
                    journal.expire_group(&sweep, group)?;
                }
            }
            remove(journal, digest, record, &mut expired)?;
            total = total.saturating_sub(record.total_bytes());
        }
    }
    // A group can span sessions: the rest of a shed group goes with it.
    for (digest, calls) in spared {
        for record in calls.iter().filter(|record| in_group(record, &shed)) {
            remove(journal, digest, record, &mut expired)?;
        }
    }
    // Every member of a marked group is gone now, so its marker can go. A
    // marker whose group has no record left goes too.
    // A pending namespace change may still restore a record after restart.
    // Keep group expiry markers until all interrupted retirements are settled.
    if !unfinished_retirements {
        for group in gone.iter().chain(&shed) {
            journal.forget_group(&sweep, group);
        }
        journal.forget_orphan_markers(&sweep, &marked, &gone);
    }
    Ok(expired)
}

fn in_group(record: &CallRecord, groups: &HashSet<&str>) -> bool {
    record
        .group
        .as_deref()
        .is_some_and(|group| groups.contains(group))
}

fn remove(
    journal: &Journal,
    digest: &str,
    record: &CallRecord,
    expired: &mut Expired,
) -> Result<()> {
    journal.remove_call(digest, &record.call)?;
    expired.calls += 1;
    expired.bytes += record.total_bytes();
    Ok(())
}

/// Free bytes on the journal's volume.
pub fn free_bytes(journal: &Journal) -> Result<u64> {
    let stat = nix::sys::statvfs::statvfs(journal.sessions_dir())
        .map_err(crate::unavailable("cannot read the journal's free space"))?;
    #[allow(clippy::unnecessary_cast)]
    let free = (stat.blocks_available() as u64).saturating_mul(stat.fragment_size() as u64);
    Ok(free)
}

/// Readies the journal for a capture: expires, and refuses when the volume
/// is still short of space.
pub fn prepare(journal: &Journal, retention: Retention) -> Result<()> {
    expire(journal, retention)?;
    // Leftovers still being removed hold space, so they go before a refusal.
    // No record names what was set aside, so a pin does not keep that.
    if free_bytes(journal)? < retention.min_free {
        journal.remove_dropped_now();
    }
    if free_bytes(journal)? < retention.min_free {
        if let Some(sweep) = journal.try_sweep()? {
            journal.remove_staging(&sweep, Duration::MAX)?;
        }
    }
    if free_bytes(journal)? < retention.min_free {
        return Err(JournalError::OverBudget(Limit::DiskPressure));
    }
    Ok(())
}

#[cfg(test)]
#[path = "retention_tests.rs"]
mod tests;
