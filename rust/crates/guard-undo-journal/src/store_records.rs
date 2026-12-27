//! Enumerating complete call records. Listing remains tolerant of unreadable
//! history; restore requires a complete inventory for its selected scope.

use std::collections::HashSet;
use std::fs;
use std::path::Path;

use super::{Journal, Session, RECORD};
use crate::record::{is_call_id, is_digest, CallRecord, CALL_SCHEMA};
use crate::{unavailable, JournalError, Result};

impl Journal {
    /// Every session, each with its calls oldest first. A call whose record
    /// does not parse is skipped, never guessed at, and so is every member of
    /// a group expiry has begun to remove.
    pub fn sessions(&self) -> Result<Vec<Session>> {
        self.sessions_with(&self.expired_groups()?)
    }

    /// Every session, with the members of groups whose markers are in
    /// `hidden` left out.
    pub(crate) fn sessions_with(&self, hidden: &HashSet<String>) -> Result<Vec<Session>> {
        self.sessions_with_mode(hidden, false)
    }

    /// Path restore may select any session, so it cannot silently skip a
    /// published call whose record this reader does not understand.
    pub(crate) fn sessions_for_restore(&self) -> Result<Vec<Session>> {
        self.sessions_with_mode(&self.expired_groups()?, true)
    }

    fn sessions_with_mode(&self, hidden: &HashSet<String>, strict: bool) -> Result<Vec<Session>> {
        let mut sessions = Vec::new();
        for entry in fs::read_dir(&self.sessions).map_err(unavailable("cannot read the journal"))? {
            let entry = entry.map_err(unavailable("cannot read the journal"))?;
            let Some(digest) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if !is_digest(&digest) {
                continue;
            }
            let calls = self.records_in(&digest, hidden, strict)?;
            if !calls.is_empty() {
                sessions.push(Session { digest, calls });
            }
        }
        sessions.sort_by(|a, b| a.calls[0].call.cmp(&b.calls[0].call));
        Ok(sessions)
    }

    #[cfg(test)]
    pub(crate) fn calls_in(&self, digest: &str) -> Result<Vec<CallRecord>> {
        self.records_in(digest, &self.expired_groups()?, false)
    }

    /// A restore cannot treat an unreadable or unsupported published record
    /// as absent. Listing and expiry retain their historical skip behavior.
    pub(crate) fn calls_for_restore(&self, digest: &str) -> Result<Vec<CallRecord>> {
        self.records_in(digest, &self.expired_groups()?, true)
    }

    fn records_in(
        &self,
        digest: &str,
        hidden: &HashSet<String>,
        strict: bool,
    ) -> Result<Vec<CallRecord>> {
        let dir = self.sessions.join(digest);
        let mut calls = Vec::new();
        let listing = match fs::read_dir(&dir) {
            Ok(listing) => listing,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(calls),
            Err(_) => return Err(JournalError::Unavailable("cannot read the journal")),
        };
        for entry in listing {
            let entry = entry.map_err(unavailable("cannot read the journal"))?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            if name.starts_with('.') {
                continue;
            }
            let record = read_record(&dir.join(name));
            if strict
                && (is_call_id(name) || record.is_some())
                && record
                    .as_ref()
                    .is_none_or(|record| record.call != name || !is_call_id(name))
            {
                return Err(JournalError::Unavailable(
                    "an unreadable or unsupported undo record prevents a complete restore",
                ));
            }
            if let Some(record) = record {
                let expiring = record
                    .group
                    .as_ref()
                    .is_some_and(|group| hidden.contains(&crate::expiring::marker(group)));
                if record.call == name && !expiring {
                    calls.push(record);
                }
            }
        }
        calls.sort_by(|a, b| a.call.cmp(&b.call));
        Ok(calls)
    }

    /// Resolve exactly the requested published call, not a tolerant session
    /// listing. A known standalone v1 record does not need the rest of its
    /// session, but an unreadable selected record or ambiguous call id must
    /// never be mistaken for a different restorable record.
    pub(crate) fn find_call_for_restore(&self, call: &str) -> Result<Option<(String, CallRecord)>> {
        if !is_call_id(call) {
            return Ok(None);
        }
        let hidden = self.expired_groups()?;
        let mut found = None;
        for entry in fs::read_dir(&self.sessions).map_err(unavailable("cannot read the journal"))? {
            let entry = entry.map_err(unavailable("cannot read the journal"))?;
            let Some(digest) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if !is_digest(&digest) {
                continue;
            }
            let dir = entry.path().join(call);
            match fs::symlink_metadata(&dir) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Ok(metadata) if metadata.is_dir() => {}
                _ => {
                    return Err(JournalError::Unavailable(
                        "cannot read the selected undo record",
                    ))
                }
            }
            if found.is_some() {
                return Err(JournalError::Unavailable(
                    "the selected undo call id is ambiguous",
                ));
            }
            let record = read_record(&dir)
                .filter(|record| record.call == call)
                .ok_or(JournalError::Unavailable(
                    "cannot read the selected undo record",
                ))?;
            found = Some((digest, record));
        }
        // Preserve the visibility rule for records in a group whose expiry
        // has already begun, even though this is not an inventory read.
        Ok(found.filter(|(_, record)| {
            !record
                .group
                .as_ref()
                .is_some_and(|group| hidden.contains(&crate::expiring::marker(group)))
        }))
    }

    /// The session digest and record of one call.
    pub fn find_call(&self, call: &str) -> Result<Option<(String, CallRecord)>> {
        Ok(self.sessions()?.into_iter().find_map(|session| {
            let digest = session.digest;
            session
                .calls
                .into_iter()
                .find(|record| record.call == call)
                .map(|record| (digest, record))
        }))
    }
}

fn read_record(dir: &Path) -> Option<CallRecord> {
    let text = fs::read(dir.join(RECORD)).ok()?;
    let record: CallRecord = serde_json::from_slice(&text).ok()?;
    (record.schema == CALL_SCHEMA).then_some(record)
}
