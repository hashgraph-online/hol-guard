//! BP-T127: the per-session provider noise counts the MCP provider floor reads (PRD 6.12).
//!
//! A verified `caution` raises at most [`PROVIDER_CAUTION_REVIEWS_PER_SESSION`] reviews per
//! provider per agent session. The relay names its session with a random `noise_session` on each
//! browser call, and the resident keeps, in memory only, what each session's calls left: the
//! provider-caused `caution` reviews they raised and the providers whose cap notice showed.
//!
//! - Only counts are kept. A review the user did not allow through covers no subject, so the next
//!   call on that subject still asks until the cap is reached. Allowed-through reviews come from
//!   the noise record, as before.
//! - A call reads its session once and writes it at most once, after its last policy pass. Each
//!   pass starts from the same counts and drops what an earlier pass kept, so a call that needs
//!   several passes counts its review once. The write adds the reviews the call raised to what the
//!   session holds then, so calls that overlap in one session each count.
//! - Only a call the relay answers with a review writes its session: the decide path's queue,
//!   approval-center and inline-prompt routes. A call deferred or answered otherwise, and the
//!   re-resolves of a claim or a package spend, write nothing, so a review the user never saw
//!   does not use up the cap.
//! - A call with no session, or one this resident no longer holds, starts from zero. Losing a
//!   session can only add reviews, never remove one.
//! - At most [`MAX_SESSIONS`] sessions are kept; the least recently written is dropped first.
//!
//! [`PROVIDER_CAUTION_REVIEWS_PER_SESSION`]: guard_contracts::PROVIDER_CAUTION_REVIEWS_PER_SESSION

use std::collections::{BTreeMap, VecDeque};
use std::sync::Mutex;

use guard_provider_integrations::noise::NoiseLedger;

/// Sessions the resident keeps counts for.
pub(crate) const MAX_SESSIONS: usize = 256;
/// A session id is 32 lowercase hex characters: 128 random bits.
const SESSION_ID_LEN: usize = 32;

/// What one session's earlier calls left for one provider.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct ProviderNoise {
    pub(crate) reviews: u32,
    pub(crate) cap_noticed: bool,
}

type SessionNoise = BTreeMap<String, ProviderNoise>;

#[derive(Default)]
struct Sessions {
    noise: BTreeMap<String, SessionNoise>,
    /// Session ids, least recently written first.
    order: VecDeque<String>,
}

impl Sessions {
    fn write(&mut self, session: &str, noise: SessionNoise) {
        self.order.retain(|held| held != session);
        self.order.push_back(session.to_owned());
        self.noise.insert(session.to_owned(), noise);
        while self.order.len() > MAX_SESSIONS {
            if let Some(oldest) = self.order.pop_front() {
                self.noise.remove(&oldest);
            }
        }
    }
}

static SESSIONS: Mutex<Option<Sessions>> = Mutex::new(None);

/// Whether `session` is a relay-minted id: 32 lowercase hex characters.
pub(crate) fn valid_session(session: &str) -> bool {
    session.len() == SESSION_ID_LEN
        && session
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn read_session(session: &str) -> SessionNoise {
    SESSIONS
        .lock()
        .ok()
        .and_then(|sessions| sessions.as_ref()?.noise.get(session).cloned())
        .unwrap_or_default()
}

/// One call's view of its session: the counts it started from and what its latest pass left.
#[derive(Debug)]
pub(crate) struct NoiseCall {
    session: String,
    start: SessionNoise,
    latest: Mutex<Option<SessionNoise>>,
}

impl NoiseCall {
    /// The call's session, or `None` for a call that names none or a malformed one.
    pub(crate) fn open(session: Option<&str>) -> Option<Self> {
        let session = session.filter(|session| valid_session(session))?;
        Some(Self {
            session: session.to_owned(),
            start: read_session(session),
            latest: Mutex::new(None),
        })
    }

    /// A ledger holding what the session's earlier calls left.
    pub(crate) fn ledger(&self) -> NoiseLedger {
        let mut ledger = NoiseLedger::new();
        for (provider_id, noise) in &self.start {
            ledger.restore_session(provider_id, noise.reviews, noise.cap_noticed);
        }
        ledger
    }

    /// Keeps what `ledger` holds for `providers` after this pass. A later pass replaces it.
    pub(crate) fn keep<'p>(
        &self,
        ledger: &NoiseLedger,
        providers: impl IntoIterator<Item = &'p str>,
    ) {
        let mut noise = self.start.clone();
        for provider_id in providers {
            let held = ProviderNoise {
                reviews: ledger.caution_reviews(provider_id),
                cap_noticed: ledger.cap_noticed(provider_id),
            };
            if held != ProviderNoise::default() {
                noise.insert(provider_id.to_owned(), held);
            }
        }
        if let Ok(mut latest) = self.latest.lock() {
            *latest = Some(noise);
        }
    }

    /// Drops what an earlier pass kept, so the call's count follows its last pass alone: a pass
    /// that returns before the provider floor keeps nothing.
    pub(crate) fn reset(&self) {
        if let Ok(mut latest) = self.latest.lock() {
            *latest = None;
        }
    }

    /// Writes what the call's last pass kept. A call whose last pass kept nothing writes nothing.
    /// It takes the call, so one call writes its session at most once.
    pub(crate) fn commit(self) {
        let Some(kept) = self.latest.into_inner().ok().flatten() else {
            return;
        };
        // Adds what this call raised to what the session holds now, so calls that overlap in one
        // session each count instead of the last to finish replacing the others.
        if let Ok(mut sessions) = SESSIONS.lock() {
            let sessions = sessions.get_or_insert_with(Sessions::default);
            let mut noise = sessions
                .noise
                .get(&self.session)
                .cloned()
                .unwrap_or_default();
            for (provider_id, held) in kept {
                let started = self.start.get(&provider_id).copied().unwrap_or_default();
                let entry = noise.entry(provider_id).or_default();
                let raised = held.reviews.saturating_sub(started.reviews);
                entry.reviews = entry.reviews.saturating_add(raised);
                entry.cap_noticed |= held.cap_noticed;
            }
            sessions.write(&self.session, noise);
        }
    }
}

#[cfg(test)]
pub(crate) fn session_noise(session: &str, provider_id: &str) -> ProviderNoise {
    read_session(session)
        .get(provider_id)
        .copied()
        .unwrap_or_default()
}

#[cfg(test)]
#[path = "provider_noise_session_tests.rs"]
mod tests;
