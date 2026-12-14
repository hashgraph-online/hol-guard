//! Held pushes and their results (GSB-T093).
//!
//! A held push waits here under its effect digest. When it is authorized,
//! the broker replays it and keeps the remote's answer in its place. A
//! retry of the same push, the same bytes to the same remote, is answered
//! from here: the pending report while it waits, the stored answer once it
//! ran. Nothing in the queue outlives the session.

use std::collections::BTreeMap;
use std::sync::Arc;

use crate::outbox_classify::PushClass;
use crate::outbox_remote::PinnedRemote;

/// The most pushes one session keeps, held or completed.
pub(crate) const MAX_ENTRIES: usize = 16;
/// The most push bytes one session keeps.
pub(crate) const MAX_BYTES: usize = 64 * 1024 * 1024;

/// A remote's answer, kept to answer a retry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Stored {
    pub status: u16,
    pub content_type: Option<String>,
    pub body: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum State {
    /// Waiting for authorization. The report the box got is kept to give
    /// a retry the same answer.
    Pending(Vec<u8>),
    /// Replayed; the remote's answer.
    Done(Stored),
}

#[derive(Clone, Debug)]
pub(crate) struct Entry {
    pub class: PushClass,
    pub key: String,
    pub remote: PinnedRemote,
    /// SHA-256 of the push body, hex.
    pub payload: String,
    pub body: Arc<Vec<u8>>,
    pub state: State,
    /// Insertion order, for eviction.
    order: u64,
}

impl Entry {
    pub(crate) fn new(
        class: PushClass,
        key: String,
        remote: PinnedRemote,
        payload: String,
        body: Arc<Vec<u8>>,
        state: State,
    ) -> Self {
        Entry {
            class,
            key,
            remote,
            payload,
            body,
            state,
            order: 0,
        }
    }

    fn size(&self) -> usize {
        self.body.len()
            + match &self.state {
                State::Pending(report) => report.len(),
                State::Done(stored) => stored.body.len(),
            }
    }
}

/// A held push as the authorization side sees it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Held {
    pub digest: String,
    pub key: String,
    pub class: &'static str,
    pub remote: String,
}

#[derive(Debug, Default)]
pub(crate) struct Queue {
    entries: BTreeMap<String, Entry>,
    next: u64,
}

impl Queue {
    /// The entry for the same push bytes to the same remote.
    pub(crate) fn find(&self, remote: &str, payload: &str) -> Option<(&str, &Entry)> {
        self.entries
            .iter()
            .find(|(_, entry)| entry.remote.id == remote && entry.payload == payload)
            .map(|(digest, entry)| (digest.as_str(), entry))
    }

    pub(crate) fn get(&self, digest: &str) -> Option<&Entry> {
        self.entries.get(digest)
    }

    /// Keep `entry`. Completed entries make room first, oldest first; a
    /// held push is never dropped for another. `false` when there is no
    /// room: the push is then held without a way to complete it.
    pub(crate) fn insert(&mut self, digest: String, mut entry: Entry) -> bool {
        if entry.size() > MAX_BYTES {
            return false;
        }
        self.entries.remove(&digest);
        while self.entries.len() >= MAX_ENTRIES || self.bytes() + entry.size() > MAX_BYTES {
            let oldest_done = self
                .entries
                .iter()
                .filter(|(_, e)| matches!(e.state, State::Done(_)))
                .min_by_key(|(_, e)| e.order)
                .map(|(digest, _)| digest.clone());
            match oldest_done {
                Some(digest) => {
                    self.entries.remove(&digest);
                }
                None => return false,
            }
        }
        self.next += 1;
        entry.order = self.next;
        self.entries.insert(digest, entry);
        true
    }

    /// Record the remote's answer for a held push. The body is no longer
    /// needed and is let go.
    pub(crate) fn complete(&mut self, digest: &str, stored: Stored) {
        if let Some(entry) = self.entries.get_mut(digest) {
            entry.state = State::Done(stored);
            entry.body = Arc::new(Vec::new());
        }
    }

    pub(crate) fn held(&self) -> Vec<Held> {
        self.entries
            .iter()
            .filter(|(_, e)| matches!(e.state, State::Pending(_)))
            .map(|(digest, e)| Held {
                digest: digest.clone(),
                key: e.key.clone(),
                class: e.class.id(),
                remote: e.remote.id.clone(),
            })
            .collect()
    }

    fn bytes(&self) -> usize {
        self.entries.values().map(Entry::size).sum()
    }
}

#[cfg(test)]
#[path = "outbox_queue_tests.rs"]
mod tests;
