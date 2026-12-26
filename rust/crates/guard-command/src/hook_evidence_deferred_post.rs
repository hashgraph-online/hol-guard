//! `persist_deferred_post_hook_command_activity`
//! (`cli/commands_support_command_activity.py`:208-246), the post-hook half of
//! the evidence writer's command-activity persistence.
//!
//! It is kept beside [`crate::hook_evidence_writer`] rather than inside it:
//! the worker there owns queueing, batching and the journal, while this is one
//! decision about how a post observation may touch a stored pre-hook row.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use serde_json::Value;

use crate::hook_evidence_writer::{
    store_refused, CommandActivityRecord, EvidenceStoreApi, EvidenceWriterDeps, PersistOutcome,
};

/// How long a finished call whose start is not stored yet waits for it. The
/// start may still be on its way when the daemon's first write is slow, or
/// when it took the library route while the finish came straight here.
const START_WAIT: Duration = Duration::from_secs(10);

/// One finished call waiting for its start. It stays journaled and queued
/// meanwhile, so a stop or a crash loses nothing.
struct StartWait {
    until: Instant,
    look_at: Instant,
    tries: u32,
    last_look: bool,
}

/// The finished calls waiting for their starts, by record id.
#[derive(Default)]
pub(crate) struct StartWaits(HashMap<String, StartWait>);

impl StartWaits {
    /// Puts the next look for `record_id`'s start off by `pause(looks so far)`.
    /// A stop does not sit the wait out: it lets the records queued behind this
    /// one go first, then the next look decides.
    pub(crate) fn defer(
        &mut self,
        record_id: String,
        now: Instant,
        stopping: bool,
        pause: impl Fn(u32) -> Duration,
    ) {
        let wait = self.0.entry(record_id).or_insert_with(|| StartWait {
            until: now + START_WAIT,
            look_at: now,
            tries: 0,
            last_look: false,
        });
        wait.tries = wait.tries.saturating_add(1);
        wait.look_at = (now + pause(wait.tries)).min(wait.until);
        wait.last_look = stopping;
    }

    /// When the next look is due. A stop looks at once. This never covers a
    /// failed write: its own pause is kept apart and always holds.
    pub(crate) fn look_at(&self, record_id: &str, stopping: bool) -> Option<Instant> {
        self.0
            .get(record_id)
            .filter(|_| !stopping)
            .map(|wait| wait.look_at)
    }

    /// Whether the call may still wait after the next look.
    pub(crate) fn may_wait(&self, record_id: &str, now: Instant) -> bool {
        self.0
            .get(record_id)
            .is_none_or(|wait| !wait.last_look && now < wait.until)
    }

    pub(crate) fn settle(&mut self, record_id: &str) {
        self.0.remove(record_id);
    }
}

/// `_activity_id()` — `f"activity:{secrets.token_hex(16)}"`.
///
/// `None` when the OS has no randomness to give: the caller retries instead of
/// falling back to a predictable id, because this value is a primary key.
fn unpaired_activity_id() -> Option<String> {
    let mut buffer = [0u8; 16];
    getrandom::fill(&mut buffer).ok()?;
    Some(format!("activity:{}", hex::encode(buffer)))
}

/// `persist_deferred_post_hook_command_activity`
/// (`cli/commands_support_command_activity.py`:208-246).
///
/// A post event carries no verdict of its own. When it pairs with a stored
/// pre-hook row it may only promote that row's proof; when it pairs with
/// nothing it is written as explicitly unpaired, so a post observation can
/// never invent a decision the pre hook did not make.
///
/// With `may_wait`, a post event that names a pre-hook row the store does not
/// hold yet asks to be tried again instead of being written as unpaired.
pub(crate) fn persist_deferred_post_hook_command_activity(
    store: &(dyn EvidenceStoreApi + Send + Sync),
    deps: &EvidenceWriterDeps,
    record: &CommandActivityRecord,
    may_wait: bool,
) -> PersistOutcome {
    if let Some(correlation) = record.correlation.as_ref() {
        let previous = match store.command_activity_by_request_correlation(correlation) {
            Ok(previous) => previous,
            Err(error) => return store_refused(&error),
        };
        if let Some(previous) = previous {
            let status = previous
                .get("execution_status")
                .and_then(Value::as_str)
                .unwrap_or_default();
            // A prevented command never ran, so no post event can describe
            // it; the stored row stands.
            if status == "prevented" {
                return PersistOutcome::Done;
            }
            let expected = if record.succeeded {
                "confirmed_success"
            } else {
                "confirmed_failure"
            };
            if status == expected {
                return PersistOutcome::Done;
            }
            if status != "allowed_unconfirmed" {
                // Two different outcomes claim the same pre-hook decision.
                // Record the conflict rather than overwriting either.
                return match store
                    .record_command_activity_observation_conflict(&deps.journal.now_utc_iso())
                {
                    Ok(()) => PersistOutcome::Done,
                    Err(error) => store_refused(&error),
                };
            }
            let current = match deps.correlation.build_correlated_post_activity(
                &previous,
                correlation,
                record.succeeded,
            ) {
                Ok(current) => current,
                Err(_) => return PersistOutcome::Retry,
            };
            return match store.transition_command_activity(&current) {
                Ok(_) => PersistOutcome::Done,
                Err(error) => store_refused(&error),
            };
        }
    }
    if !record.has_command {
        return PersistOutcome::Done;
    }
    if may_wait && record.correlation.is_some() {
        return PersistOutcome::AwaitStart;
    }
    let Some(activity_id) = unpaired_activity_id() else {
        // Without randomness the id could repeat and collide with a stored
        // row's primary key; retry rather than write a guessable one.
        return PersistOutcome::Retry;
    };
    let evidence = match deps.correlation.build_unpaired_post_evidence(
        &activity_id,
        &deps.journal.now_utc_iso(),
        &record.harness,
        record.succeeded,
    ) {
        Ok(evidence) => evidence,
        Err(_) => return PersistOutcome::Retry,
    };
    match store.record_command_activity(&evidence, record.invocation_preview.as_deref()) {
        Ok(_) => PersistOutcome::Done,
        Err(error) => store_refused(&error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_wait_for_a_start_is_bounded() {
        let now = Instant::now();
        let pause = |tries| Duration::from_secs(u64::from(tries));
        let mut waits = StartWaits::default();
        assert!(waits.may_wait("post", now));
        assert_eq!(waits.look_at("post", false), None);

        waits.defer("post".to_owned(), now, false, pause);
        assert_eq!(
            waits.look_at("post", false),
            Some(now + Duration::from_secs(1))
        );
        assert_eq!(waits.look_at("post", true), None, "a stop looks at once");
        assert!(waits.may_wait("post", now + START_WAIT / 2));
        assert!(!waits.may_wait("post", now + START_WAIT));

        let late = now + START_WAIT - Duration::from_millis(1);
        waits.defer("post".to_owned(), late, false, pause);
        assert_eq!(
            waits.look_at("post", false),
            Some(now + START_WAIT),
            "a pause never outlasts the wait"
        );

        waits.defer("post".to_owned(), now, true, pause);
        assert!(!waits.may_wait("post", now), "a stop allows one more look");

        waits.settle("post");
        assert!(waits.may_wait("post", now));
    }
}
