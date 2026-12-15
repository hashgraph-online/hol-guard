//! The git outbox (GSB-T090 to T095, T097).
//!
//! A box never pushes. Its git's push reaches the broker, which reads the
//! ref updates and the pack, brings the remote's current state into a bare
//! staging repository of its own, and classifies the push from what it
//! would change on the remote. A routine push goes on at once with the
//! credential the box never sees. A push that needs a person waits in the
//! session's queue, and the box's git gets a report that says so. A push
//! that carries a credential the session lends is refused for good.
//!
//! The outbox decides from ref updates and objects alone, so `git push`, an
//! alias, a wrapper script and any other client that speaks the protocol
//! get the same class.

use std::fmt;
use std::path::PathBuf;
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use sha2::{Digest, Sha256};

use crate::effect_release::Release;
use crate::outbox_classify::{classify, pattern_matches, Facts, PushClass, Screen, Unscreened};
use crate::outbox_effect::{self, answered_since, effect};
use crate::outbox_queue::{Entry, Held, Queue, State, Stored};
use crate::outbox_remote::{Failed, PinnedRemote, Remote, Transport};
use crate::outbox_staging::{Staging, MAX_PACK};
use crate::outbox_wire::{read_push, refusal_report, Push};

#[path = "outbox_claim.rs"]
mod claims;
#[path = "outbox_sync.rs"]
mod syncing;

use claims::claim;
use syncing::{keep_accepted, sync};

/// The largest push the outbox reads. A larger one is refused whole.
pub const MAX_PUSH: usize = 64 * 1024 * 1024;
/// The most of an advertisement the outbox reads.
pub(crate) const MAX_ADVERTISEMENT: u64 = 16 * 1024 * 1024;
/// The most of a remote's answer to a push the outbox keeps.
const MAX_RESULT: u64 = 1024 * 1024;
/// How long a push waits for another request sending the same push.
const CLAIM_WAIT: Duration = Duration::from_secs(120);
pub(crate) const RESULT_TYPE: &str = "application/x-git-receive-pack-result";

/// The write-time secret-literal rule the runtime supplies.
pub type LiteralScreen = Arc<dyn Fn(&str) -> bool + Send + Sync>;

/// What a session's outbox is built from.
#[derive(Clone, Debug)]
pub struct OutboxConfig {
    /// Where the staging repositories live: one per remote, under Guard's
    /// own state, never in the workspace. The directory is this outbox's
    /// alone, and goes when the outbox does.
    pub staging: PathBuf,
    /// The git program the outbox runs.
    pub git: PathBuf,
    /// The workspace's remotes.
    pub remotes: Vec<PinnedRemote>,
    /// Protected-ref patterns from policy, over branch names.
    pub protected: Vec<String>,
}

pub struct Outbox {
    config: OutboxConfig,
    screen: Option<LiteralScreen>,
    queue: Mutex<Queue>,
    /// Signalled when a claim on a push is let go.
    settled: Condvar,
    /// One push at a time touches staging.
    work: Mutex<()>,
}

/// The last owner of an outbox, the session or a connection that outlived
/// it, removes its staging once its work is done.
impl Drop for Outbox {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.config.staging);
    }
}

impl fmt::Debug for Outbox {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Outbox")
            .field("remotes", &self.config.remotes.len())
            .field("protected", &self.config.protected.len())
            .field("screen", &self.screen.is_some())
            .finish_non_exhaustive()
    }
}

impl Outbox {
    pub fn new(config: OutboxConfig, screen: Option<LiteralScreen>) -> Self {
        Outbox {
            config,
            screen,
            queue: Mutex::new(Queue::default()),
            settled: Condvar::new(),
            work: Mutex::new(()),
        }
    }

    pub fn remotes(&self) -> &[PinnedRemote] {
        &self.config.remotes
    }

    /// The pushes waiting for authorization.
    pub fn held(&self) -> Vec<Held> {
        self.queue().held()
    }

    pub(crate) fn git(&self) -> &std::path::Path {
        &self.config.git
    }

    pub(crate) fn local(&self, id: &str) -> Option<&PinnedRemote> {
        self.config
            .remotes
            .iter()
            .find(|r| r.id == id && matches!(r.remote, Remote::Local { .. }))
    }

    /// The remote a code-host push names, and whether it is one of the
    /// workspace's.
    pub(crate) fn https(&self, host: &str, path: &str) -> Option<(PinnedRemote, bool)> {
        let named = PinnedRemote::https(host, path)?;
        let pinned = self.config.remotes.iter().any(|r| r.remote == named.remote);
        Some((named, pinned))
    }

    fn queue(&self) -> std::sync::MutexGuard<'_, Queue> {
        self.queue.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// What the box's git gets back.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Answer {
    pub status: u16,
    pub content_type: Option<String>,
    pub body: Vec<u8>,
    pub class: Option<PushClass>,
    pub digest: Option<String>,
}

impl Answer {
    fn stored(stored: Stored, class: PushClass, digest: &str) -> Self {
        Answer {
            status: stored.status,
            content_type: stored.content_type,
            body: stored.body,
            class: Some(class),
            digest: Some(digest.to_owned()),
        }
    }

    /// The report a held or blocked push gets, on every attempt.
    fn held(report: Vec<u8>, class: PushClass, digest: String) -> Self {
        Answer {
            status: 200,
            content_type: Some(RESULT_TYPE.to_owned()),
            body: report,
            class: Some(class),
            digest: Some(digest),
        }
    }

    pub(crate) fn plain(status: u16, text: &str) -> Self {
        Answer {
            status,
            content_type: Some("text/plain; charset=utf-8".to_owned()),
            body: text.as_bytes().to_vec(),
            class: None,
            digest: None,
        }
    }
}

/// One push from the box to `remote`.
pub(crate) fn push(
    outbox: &Outbox,
    transport: &Transport<'_>,
    remote: &PinnedRemote,
    pinned: bool,
    body: Vec<u8>,
) -> Answer {
    let payload = hex::encode(Sha256::digest(&body));
    let Some(parsed) = read_push(&body) else {
        return Answer::plain(400, "Guard could not read this push.\n");
    };
    // An answer saved since the push was held releases it on this attempt; on
    // an unattended host one nothing covers is refused. A push that stays
    // held, or that another request is sending, is answered by its claim.
    let pending = outbox
        .queue()
        .find(&remote.id, &payload)
        .filter(|(_, entry)| matches!(entry.state, State::Pending(_)))
        .map(|(d, e)| (d.to_owned(), e.clone()));
    if let Some((digest, entry)) = pending {
        let release = answered_since(transport, &entry, &digest);
        if release.releases() {
            if let Some((class, stored)) = complete(outbox, transport, &digest) {
                return Answer::stored(stored, class, &digest);
            }
        } else if release == Release::Refuse {
            let reason = unattended_reason(entry.class, &digest);
            return Answer::held(refusal_report(&parsed, &reason), entry.class, digest);
        }
    }
    let refused = |reason: &str| Answer {
        status: 200,
        content_type: Some(RESULT_TYPE.to_owned()),
        body: refusal_report(&parsed, reason),
        class: None,
        digest: None,
    };
    let room = body.len() + MAX_RESULT as usize;
    let claim = match claim(outbox, &remote.id, &payload, room) {
        Ok(claim) => claim,
        Err(Some(found)) => return found,
        Err(None) => return refused("refused by Guard: too many pushes await approval"),
    };
    let class = {
        let _work = outbox.work.lock().unwrap_or_else(|e| e.into_inner());
        stage_and_classify(outbox, transport, remote, pinned, &parsed, &body)
    };
    let Ok(class) = class else {
        return refused("refused by Guard: the push could not be screened whole");
    };
    let Some((key, digest)) = effect(class, remote, &parsed, &payload) else {
        return Answer::plain(500, "Guard could not name this push.\n");
    };
    let short = &digest[..12];
    // A held push a saved answer covers goes on as a routine one does. On an
    // unattended host one nothing covers is refused, not held (GSB-T125).
    let release = if class.blocked() || class == PushClass::Routine {
        Release::Ask
    } else {
        outbox_effect::released(transport, class, remote, &parsed, &key, &digest)
    };
    if class == PushClass::Routine || release.releases() {
        let (stored, sent) = replay(transport, remote, body.clone());
        if !sent {
            // Nothing reached the remote: the push may be sent again.
            return Answer::stored(stored, class, &digest);
        }
        keep_accepted(outbox, remote, &parsed, &stored);
        let entry = Entry::new(
            class,
            key,
            remote.clone(),
            payload.clone(),
            Arc::new(Vec::new()),
            State::Done(stored.clone()),
        );
        claim.settle(Some((digest.clone(), entry)));
        return Answer::stored(stored, class, &digest);
    }
    let reason = if class.blocked() {
        format!("blocked by Guard ({}, effect {short})", class.id())
    } else if release == Release::Refuse {
        unattended_reason(class, &digest)
    } else {
        format!(
            "held by Guard for approval ({}, effect {short})",
            class.id()
        )
    };
    let report = refusal_report(&parsed, &reason);
    if !class.blocked() && release != Release::Refuse {
        // Written before the queue takes the body, which `parsed` borrows.
        // Nothing holds a refused push, so nothing may offer to approve it.
        let full = refused(&format!(
            "refused by Guard: too many pushes await approval (effect {short})"
        ));
        let entry = Entry::new(
            class,
            key,
            remote.clone(),
            payload.clone(),
            Arc::new(body),
            State::Pending(report.clone()),
        );
        if !claim.settle(Some((digest.clone(), entry))) {
            return Answer {
                class: Some(class),
                ..full
            };
        }
    }
    Answer::held(report, class, digest)
}

/// Why a held push is refused on a host where nobody approves (GSB-T125).
fn unattended_reason(class: PushClass, digest: &str) -> String {
    format!(
        "blocked by Guard ({}, effect {}): nobody approves on this host",
        class.id(),
        &digest[..12]
    )
}

/// Replay a held push once it is authorized. `None` for a digest that is
/// not held, or that another authorization is already sending. A send
/// that never reached the remote leaves the push held, to be authorized
/// again.
pub(crate) fn complete(
    outbox: &Outbox,
    transport: &Transport<'_>,
    digest: &str,
) -> Option<(PushClass, Stored)> {
    let (class, remote, body) = outbox.queue().begin(digest)?;
    let (stored, sent) = replay(transport, &remote, body.as_ref().clone());
    if !sent {
        outbox.queue().hold_again(digest);
        return Some((class, stored));
    }
    if let Some(parsed) = read_push(&body) {
        keep_accepted(outbox, &remote, &parsed, &stored);
    }
    outbox.queue().complete(digest, stored.clone());
    Some((class, stored))
}

/// Classify a push from what staging holds once it is brought up to date.
/// A pack that cannot be indexed and read whole is [`Unscreened`]; the pack
/// of a push refused for good is dropped from staging again.
fn stage_and_classify(
    outbox: &Outbox,
    transport: &Transport<'_>,
    remote: &PinnedRemote,
    pinned: bool,
    push: &Push<'_>,
    body: &[u8],
) -> Result<PushClass, Unscreened> {
    let known = transport.session.context.credentials.known();
    if known.found_in(body) {
        return Ok(PushClass::KnownSecret);
    }
    // Room for a fetch and for the pushed pack with its index.
    let need = MAX_PACK + 2 * body.len() as u64;
    if !crate::outbox_staging::reserve(&outbox.config.staging, need) {
        return Err(Unscreened);
    }
    let staging = Staging::open(outbox.git(), &outbox.config.staging.join(&remote.id))
        .map_err(|_| Unscreened)?;
    let synced = sync(&staging, transport, remote, push);
    // Every object the pack carries is screened, reachable from a pushed
    // tip or not: the remote stores them all.
    let pushed = if push.pack.is_empty() {
        None
    } else {
        Some(staging.index_pushed(push.pack).ok_or(Unscreened)?)
    };
    let shipped = pushed.as_ref().map_or(&[][..], |p| p.ids.as_slice());
    let protection = |branch: &str| -> Option<bool> {
        if outbox
            .config
            .protected
            .iter()
            .any(|pattern| pattern_matches(pattern, branch))
        {
            return Some(true);
        }
        transport.protected(&remote.remote, branch)
    };
    let (head, bases) = match &synced {
        Some(synced) => (
            synced.head.as_deref().filter(|id| staging.has(id)),
            synced.bases.as_slice(),
        ),
        None => (None, &[][..]),
    };
    let facts = Facts {
        pinned,
        staging: &staging,
        head,
        bases,
        shipped,
        protection: &protection,
        known,
        screen: outbox.screen.as_deref().map(|s| s as &Screen),
    };
    let class = classify(push, &facts);
    if !matches!(class, Ok(class) if !class.blocked()) {
        if let Some(name) = pushed.as_ref().and_then(|p| p.pack.as_deref()) {
            staging.drop_pack(name);
        }
    }
    let class = class?;
    Ok(if class.blocked() || synced.is_some() {
        class
    } else {
        class.max(PushClass::Unknown)
    })
}

/// Send a push. The remote's answer, screened for lent values, and whether
/// the remote may have read the push.
fn replay(transport: &Transport<'_>, remote: &PinnedRemote, body: Vec<u8>) -> (Stored, bool) {
    let failed = || Stored {
        status: 502,
        content_type: Some("text/plain; charset=utf-8".to_owned()),
        body: b"Guard could not complete this push with the remote.\n".to_vec(),
    };
    let response = match transport.push(&remote.remote, body) {
        Ok(response) => response,
        Err(Failed::Unsent) => return (failed(), false),
        Err(Failed::Sent) => return (failed(), true),
    };
    let status = response.status;
    let content_type = response.content_type.clone();
    let known = transport.session.context.credentials.known();
    let stored = match response.read_screened(MAX_RESULT, known) {
        Some(body) => Stored {
            status,
            content_type,
            body,
        },
        None => failed(),
    };
    (stored, true)
}

#[cfg(test)]
#[path = "outbox_tests.rs"]
mod tests;
