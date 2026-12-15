//! Held pushes and their results (GSB-T093).
//!
//! A held push waits here under its effect digest. When it is authorized,
//! the broker replays it and keeps the remote's answer in its place. A
//! retry of the same push, the same bytes to the same remote, is answered
//! from here: the pending report while it waits, the stored answer once it
//! ran. Nothing in the queue outlives the session.
//!
//! A push is claimed before the outbox classifies it, by remote and push
//! bytes. The claim holds a place for its answer, so a push that changes a
//! remote always has room to be remembered, and a second copy of the same
//! push waits for the first instead of being sent again.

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
    /// Authorized and being sent. A retry still gets the pending report.
    Sending(Vec<u8>),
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
                State::Pending(report) | State::Sending(report) => report.len(),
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

/// What a claim on a push found.
#[derive(Debug)]
pub(crate) enum Claim {
    /// The push is already here, under this digest.
    Found(String, PushClass, State),
    /// Another request holds the claim on the same push.
    Busy,
    /// The claim is this request's.
    Claimed,
    /// No room is left for another push's answer.
    Full,
}

#[derive(Debug, Default)]
pub(crate) struct Queue {
    entries: BTreeMap<String, Entry>,
    /// Pushes being classified or sent, by remote id and payload, with the
    /// bytes each holds a place for.
    claims: BTreeMap<(String, String), usize>,
    next: u64,
}

impl Queue {
    /// Claim the push of `payload` to `remote`, holding a place of `bytes`
    /// for its answer.
    pub(crate) fn claim(&mut self, remote: &str, payload: &str, bytes: usize) -> Claim {
        if let Some((digest, entry)) = self.find(remote, payload) {
            return Claim::Found(digest.to_owned(), entry.class, entry.state.clone());
        }
        let key = (remote.to_owned(), payload.to_owned());
        if self.claims.contains_key(&key) {
            return Claim::Busy;
        }
        if !self.make_room(bytes) {
            return Claim::Full;
        }
        self.claims.insert(key, bytes);
        Claim::Claimed
    }

    /// Let a claim go, keeping `kept` in its place. `false` when `kept`
    /// could not be kept.
    pub(crate) fn settle(
        &mut self,
        remote: &str,
        payload: &str,
        kept: Option<(String, Entry)>,
    ) -> bool {
        self.claims.remove(&(remote.to_owned(), payload.to_owned()));
        kept.is_none_or(|(digest, entry)| self.insert(digest, entry))
    }

    /// The entry for the same push bytes to the same remote.
    pub(crate) fn find(&self, remote: &str, payload: &str) -> Option<(&str, &Entry)> {
        self.entries
            .iter()
            .find(|(_, entry)| entry.remote.id == remote && entry.payload == payload)
            .map(|(digest, entry)| (digest.as_str(), entry))
    }

    #[cfg(test)]
    pub(crate) fn get(&self, digest: &str) -> Option<&Entry> {
        self.entries.get(digest)
    }

    /// Keep `entry`. Completed entries make room first, oldest first; a
    /// held push is never dropped for another. `false` when there is no
    /// room: the push is then held without a way to complete it.
    pub(crate) fn insert(&mut self, digest: String, mut entry: Entry) -> bool {
        self.entries.remove(&digest);
        if !self.make_room(entry.size()) {
            return false;
        }
        self.next += 1;
        entry.order = self.next;
        self.entries.insert(digest, entry);
        true
    }

    /// Drop completed entries, oldest first, until one more entry of
    /// `bytes` fits beside every entry and claim. A held push is never
    /// dropped for another.
    fn make_room(&mut self, bytes: usize) -> bool {
        let claimed: usize = self.claims.values().sum();
        loop {
            let count = self.entries.len() + self.claims.len() + 1;
            let size = self.bytes().saturating_add(claimed).saturating_add(bytes);
            if count <= MAX_ENTRIES && size <= MAX_BYTES {
                return true;
            }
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
    }

    /// Mark an authorized push as being sent, and hand over what sending it
    /// needs. `None` unless it is held and not already being sent.
    pub(crate) fn begin(
        &mut self,
        digest: &str,
    ) -> Option<(PushClass, PinnedRemote, Arc<Vec<u8>>)> {
        let entry = self.entries.get_mut(digest)?;
        let State::Pending(report) = &mut entry.state else {
            return None;
        };
        entry.state = State::Sending(std::mem::take(report));
        Some((entry.class, entry.remote.clone(), entry.body.clone()))
    }

    /// Hold a push again whose send never reached the remote, so a later
    /// authorization can send it.
    pub(crate) fn hold_again(&mut self, digest: &str) {
        if let Some(entry) = self.entries.get_mut(digest) {
            if let State::Sending(report) = &mut entry.state {
                entry.state = State::Pending(std::mem::take(report));
            }
        }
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
