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

/// Expires by age, then by size, oldest session first.
pub fn expire(journal: &Journal, retention: Retention) -> Result<Expired> {
    expire_at(journal, retention, now_secs())
}

pub(crate) fn expire_at(journal: &Journal, retention: Retention, now: u64) -> Result<Expired> {
    let mut expired = Expired::default();
    let Some(sweep) = journal.try_sweep()? else {
        return Ok(expired);
    };
    journal.remove_staging(&sweep)?;
    let cutoff = now.saturating_sub(retention.max_age.as_secs());
    let sessions = journal.sessions()?;
    // The records one restore or one contained command writes share a group
    // and expire together, so a surviving member never restores only part
    // of what the group changed.
    let mut gone: HashSet<&str> = HashSet::new();
    for record in sessions.iter().flat_map(|session| &session.calls) {
        if record.created_at < cutoff {
            gone.extend(record.group.as_deref());
        }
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
            remove(journal, digest, record, &mut expired)?;
            total = total.saturating_sub(record.total_bytes());
            shed.extend(record.group.as_deref());
        }
    }
    // A group can span sessions: the rest of a shed group goes with it.
    for (digest, calls) in spared {
        for record in calls.iter().filter(|record| in_group(record, &shed)) {
            remove(journal, digest, record, &mut expired)?;
        }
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
    if free_bytes(journal)? < retention.min_free {
        return Err(JournalError::OverBudget(Limit::DiskPressure));
    }
    Ok(())
}

#[cfg(test)]
#[path = "retention_tests.rs"]
mod tests;
