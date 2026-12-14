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
use std::sync::{Arc, Mutex};

use guard_contracts::{compute_effect_digest, compute_effect_key, EffectClassId, Sha256Hex};
use sha2::{Digest, Sha256};

use crate::outbox_classify::{classify, pattern_matches, Facts, PushClass, Screen};
use crate::outbox_queue::{Entry, Held, Queue, State, Stored};
use crate::outbox_remote::{PinnedRemote, Remote, Service, Transport};
use crate::outbox_staging::Staging;
use crate::outbox_wire::{read_advertisement, read_push, refusal_report, skip_acknowledgement};
use crate::outbox_wire::{want_request, Push};

/// The largest push the outbox reads. A larger one is refused whole.
pub const MAX_PUSH: usize = 64 * 1024 * 1024;
/// The most of an advertisement the outbox reads.
pub(crate) const MAX_ADVERTISEMENT: u64 = 16 * 1024 * 1024;
/// The most of a remote's answer to a push the outbox keeps.
const MAX_RESULT: u64 = 1024 * 1024;
pub(crate) const RESULT_TYPE: &str = "application/x-git-receive-pack-result";

/// The write-time secret-literal rule the runtime supplies.
pub type LiteralScreen = Arc<dyn Fn(&str) -> bool + Send + Sync>;

/// What a session's outbox is built from.
#[derive(Clone, Debug)]
pub struct OutboxConfig {
    /// Where the staging repositories live: one per remote, under Guard's
    /// own state, never in the workspace.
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
    /// One push at a time touches staging.
    work: Mutex<()>,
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
    if let Some((digest, entry)) = outbox.queue().find(&remote.id, &payload) {
        let answer = match &entry.state {
            State::Pending(report) => Answer {
                status: 200,
                content_type: Some(RESULT_TYPE.to_owned()),
                body: report.clone(),
                class: Some(entry.class),
                digest: Some(digest.to_owned()),
            },
            State::Done(stored) => Answer::stored(stored.clone(), entry.class, digest),
        };
        return answer;
    }
    let Some(parsed) = read_push(&body) else {
        return Answer::plain(400, "Guard could not read this push.\n");
    };
    let class = {
        let _work = outbox.work.lock().unwrap_or_else(|e| e.into_inner());
        stage_and_classify(outbox, transport, remote, pinned, &parsed, &body)
    };
    let Some((key, digest)) = effect(class, remote, &parsed, &payload) else {
        return Answer::plain(500, "Guard could not name this push.\n");
    };
    let short = &digest[..12];
    if class == PushClass::Routine {
        let stored = replay(transport, remote, body.clone());
        if stored.status == 200 {
            keep_pushed(outbox, remote, &parsed);
        }
        let entry = Entry::new(
            class,
            key,
            remote.clone(),
            payload,
            Arc::new(Vec::new()),
            State::Done(stored.clone()),
        );
        outbox.queue().insert(digest.clone(), entry);
        return Answer::stored(stored, class, &digest);
    }
    let reason = if class.blocked() {
        format!("blocked by Guard ({}, effect {short})", class.id())
    } else {
        format!(
            "held by Guard for approval ({}, effect {short})",
            class.id()
        )
    };
    let report = refusal_report(&parsed, &reason);
    if !class.blocked() {
        // Written before the queue takes the body, which `parsed` borrows.
        // Nothing holds a refused push, so nothing may offer to approve it.
        let full = refusal_report(
            &parsed,
            &format!("refused by Guard: too many pushes await approval (effect {short})"),
        );
        let entry = Entry::new(
            class,
            key,
            remote.clone(),
            payload,
            Arc::new(body),
            State::Pending(report.clone()),
        );
        if !outbox.queue().insert(digest.clone(), entry) {
            return Answer {
                status: 200,
                content_type: Some(RESULT_TYPE.to_owned()),
                body: full,
                class: Some(class),
                digest: None,
            };
        }
    }
    Answer {
        status: 200,
        content_type: Some(RESULT_TYPE.to_owned()),
        body: report,
        class: Some(class),
        digest: Some(digest),
    }
}

/// Replay a held push once it is authorized. `None` for a digest that is
/// not held.
pub(crate) fn complete(
    outbox: &Outbox,
    transport: &Transport<'_>,
    digest: &str,
) -> Option<(PushClass, Stored)> {
    let (class, remote, body) = {
        let queue = outbox.queue();
        let entry = queue.get(digest)?;
        if !matches!(entry.state, State::Pending(_)) {
            return None;
        }
        (entry.class, entry.remote.clone(), entry.body.clone())
    };
    let stored = replay(transport, &remote, body.as_ref().clone());
    if stored.status == 200 {
        if let Some(parsed) = read_push(&body) {
            let _work = outbox.work.lock().unwrap_or_else(|e| e.into_inner());
            keep_pushed(outbox, &remote, &parsed);
        }
    }
    outbox.queue().complete(digest, stored.clone());
    Some((class, stored))
}

fn stage_and_classify(
    outbox: &Outbox,
    transport: &Transport<'_>,
    remote: &PinnedRemote,
    pinned: bool,
    push: &Push<'_>,
    body: &[u8],
) -> PushClass {
    let known = transport.session.context.credentials.known();
    if known.found_in(body) {
        return PushClass::KnownSecret;
    }
    let Ok(staging) = Staging::open(outbox.git(), &outbox.config.staging.join(&remote.id)) else {
        return PushClass::Unknown;
    };
    let head = sync(&staging, transport, remote, push);
    // Every object the pack carries is screened, reachable from a pushed
    // tip or not: the remote stores them all.
    let shipped = if push.pack.is_empty() {
        Some(Vec::new())
    } else {
        staging.index_pushed(&push.pack)
    };
    let indexed = shipped.is_some();
    let shipped = shipped.unwrap_or_default();
    let head_id = head.as_ref().and_then(|h| h.clone());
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
    let facts = Facts {
        pinned,
        staging: &staging,
        head: head_id.as_deref().filter(|id| staging.has(id)),
        shipped: &shipped,
        protection: &protection,
        known,
        screen: outbox.screen.as_deref().map(|s| s as &Screen),
    };
    let class = classify(push, &facts);
    if class.blocked() || (head.is_some() && indexed) {
        class
    } else {
        class.max(PushClass::Unknown)
    }
}

/// Bring the remote's tips for the refs the push names, and its default
/// branch, into staging. `Some(head)` once staging holds them.
fn sync(
    staging: &Staging,
    transport: &Transport<'_>,
    remote: &PinnedRemote,
    push: &Push<'_>,
) -> Option<Option<String>> {
    let response = transport
        .advertise(&remote.remote, Service::UploadPack)
        .ok()?;
    if response.status != 200 {
        return None;
    }
    let body = response.read_all(MAX_ADVERTISEMENT)?;
    let advertised = read_advertisement(&body, Service::UploadPack.name())?;
    let mut tips: Vec<(String, String)> = push
        .updates
        .iter()
        .filter_map(|u| {
            advertised
                .get(&u.name)
                .map(|id| (u.name.clone(), id.to_owned()))
        })
        .collect();
    let head = advertised.head_id().map(str::to_owned);
    if let (Some(id), Some(name)) = (&head, &advertised.head) {
        tips.push((name.clone(), id.clone()));
    }
    let mut wants: Vec<String> = tips
        .iter()
        .map(|(_, id)| id.clone())
        .filter(|id| !staging.has(id))
        .collect();
    wants.sort();
    wants.dedup();
    if !wants.is_empty() {
        let request = want_request(&wants, &staging.kept());
        let mut answer = transport
            .call(&remote.remote, Service::UploadPack, request)
            .ok()?;
        if answer.status != 200 {
            return None;
        }
        skip_acknowledgement(&mut answer.body)?;
        if !staging.index(&mut answer.body) {
            return None;
        }
    }
    for (name, id) in &tips {
        staging.keep(&format!("remote/{}", name_key(name)), id);
    }
    Some(head)
}

/// Keep the tips a push left on the remote as bases for the next fetch.
fn keep_pushed(outbox: &Outbox, remote: &PinnedRemote, push: &Push<'_>) {
    let Ok(staging) = Staging::open(outbox.git(), &outbox.config.staging.join(&remote.id)) else {
        return;
    };
    for update in push.updates.iter().filter(|u| !u.deletes()) {
        staging.keep(&format!("remote/{}", name_key(&update.name)), &update.new);
    }
}

fn name_key(name: &str) -> String {
    hex::encode(&Sha256::digest(name.as_bytes())[..12])
}

fn replay(transport: &Transport<'_>, remote: &PinnedRemote, body: Vec<u8>) -> Stored {
    let failed = || Stored {
        status: 502,
        content_type: Some("text/plain; charset=utf-8".to_owned()),
        body: b"Guard could not reach the remote to complete this push.\n".to_vec(),
    };
    let Ok(response) = transport.call(&remote.remote, Service::ReceivePack, body) else {
        return failed();
    };
    let status = response.status;
    let content_type = response.content_type.clone();
    match response.read_all(MAX_RESULT) {
        Some(body) => Stored {
            status,
            content_type,
            body,
        },
        None => failed(),
    }
}

/// The push's effect key and digest. The target names the remote and the
/// refs; the payload is the push itself.
fn effect(
    class: PushClass,
    remote: &PinnedRemote,
    push: &Push<'_>,
    payload: &str,
) -> Option<(String, String)> {
    let class_id = EffectClassId::try_from(class.id().to_owned()).ok()?;
    let mut refs: Vec<&str> = push.updates.iter().map(|u| u.name.as_str()).collect();
    refs.sort_unstable();
    let target = hash_hex(&format!("{}\n{}", remote.id, refs.join("\n")))?;
    let credential = match &remote.remote {
        Remote::Https { host, .. } => Some(hash_hex(&format!("git-https:{host}"))?),
        Remote::Local { .. } => None,
    };
    let key =
        compute_effect_key(&class_id, &target, credential.as_ref(), class.conditions()).ok()?;
    let payload = Sha256Hex::try_from(payload.to_owned()).ok()?;
    let digest = compute_effect_digest(&key, &payload).ok()?;
    Some((key.as_str().to_owned(), digest.as_str().to_owned()))
}

fn hash_hex(text: &str) -> Option<Sha256Hex> {
    Sha256Hex::try_from(hex::encode(Sha256::digest(text.as_bytes()))).ok()
}

#[cfg(test)]
#[path = "outbox_tests.rs"]
mod tests;
