//! Retry shutdown observations without losing completed evidence commits.

use std::thread;
use std::time::{Duration, Instant};

use super::{AttemptError, ConsumerReply, NativeEvidenceConsumer};

const QUIESCENCE_RETRY: Duration = Duration::from_millis(10);

impl NativeEvidenceConsumer {
    pub(super) fn request_until_settled(
        &self,
        wait_for_quiescence: bool,
        deadline: Instant,
        attempt: impl FnMut() -> Result<ConsumerReply, AttemptError>,
    ) -> Result<ConsumerReply, String> {
        settle_until_deadline(wait_for_quiescence, deadline, attempt, || {
            self.note_failure()
        })
    }
}

pub(super) fn settle_until_deadline(
    wait_for_quiescence: bool,
    deadline: Instant,
    mut attempt: impl FnMut() -> Result<ConsumerReply, AttemptError>,
    mut note_failure: impl FnMut(),
) -> Result<ConsumerReply, String> {
    let mut reply = match attempt() {
        Ok(reply) => reply,
        Err(AttemptError::Admission(error)) => return Err(error),
        Err(AttemptError::Commit(error)) => {
            note_failure();
            return Err(error);
        }
    };
    while wait_for_quiescence && !reply.quiesced {
        if deadline.saturating_duration_since(Instant::now()) <= QUIESCENCE_RETRY {
            break;
        }
        // A producer or recovery worker may still owe evidence. Do not
        // hold the consumer gate while waiting for it.
        thread::sleep(QUIESCENCE_RETRY);
        if Instant::now() >= deadline {
            break;
        }
        let mut next = match attempt() {
            Ok(next) => next,
            Err(error) => {
                let reason = match error {
                    AttemptError::Admission(reason) => reason,
                    AttemptError::Commit(reason) => {
                        note_failure();
                        reason
                    }
                };
                reply.outcome.failure = Some(reason);
                break;
            }
        };
        next.outcome.pages = next.outcome.pages.saturating_add(reply.outcome.pages);
        next.outcome.record_count = next
            .outcome
            .record_count
            .saturating_add(reply.outcome.record_count);
        next.acknowledged = next.acknowledged.or(reply.acknowledged);
        if next.writer_health_busy {
            // A busy writer slot cannot confirm that a known fatal cleared.
            next.outcome.store_fatal = next.outcome.store_fatal.or(reply.outcome.store_fatal);
        }
        next.outcome.failure = next.outcome.failure.or(reply.outcome.failure);
        reply = next;
    }
    Ok(reply)
}
