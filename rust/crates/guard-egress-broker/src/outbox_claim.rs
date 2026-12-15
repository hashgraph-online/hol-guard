//! Claims on pushes (GSB-T093): one request at a time classifies and
//! sends a given push to a given remote. Another request with the same
//! push waits for the first one's answer instead of sending it again.

use std::time::Instant;

use super::{Answer, Outbox, CLAIM_WAIT, RESULT_TYPE};
use crate::outbox_classify::PushClass;
use crate::outbox_queue::{Claim, Entry, State};

/// A request's claim on one push. Let go when dropped.
pub(super) struct Claimed<'o> {
    outbox: &'o Outbox,
    remote: String,
    payload: String,
    settled: bool,
}

impl Claimed<'_> {
    /// Let the claim go, keeping `kept` in its place.
    pub(super) fn settle(mut self, kept: Option<(String, Entry)>) -> bool {
        self.settled = true;
        let kept = self
            .outbox
            .queue()
            .settle(&self.remote, &self.payload, kept);
        self.outbox.settled.notify_all();
        kept
    }
}

impl Drop for Claimed<'_> {
    fn drop(&mut self) {
        if !self.settled {
            self.outbox
                .queue()
                .settle(&self.remote, &self.payload, None);
            self.outbox.settled.notify_all();
        }
    }
}

/// Claim the push of `payload` to `remote`. A push already here is
/// answered as it stands; one another request is sending is waited for.
/// `Err(None)` when there is no room for the push's answer.
pub(super) fn claim<'o>(
    outbox: &'o Outbox,
    remote: &str,
    payload: &str,
    room: usize,
) -> Result<Claimed<'o>, Option<Answer>> {
    let deadline = Instant::now() + CLAIM_WAIT;
    let mut queue = outbox.queue();
    loop {
        match queue.claim(remote, payload, room) {
            Claim::Found(digest, class, state) => {
                return Err(Some(found(&digest, class, state)));
            }
            Claim::Claimed => {
                return Ok(Claimed {
                    outbox,
                    remote: remote.to_owned(),
                    payload: payload.to_owned(),
                    settled: false,
                })
            }
            Claim::Full => return Err(None),
            Claim::Busy => {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    return Err(Some(Answer::plain(
                        503,
                        "Guard is still sending this same push.\n",
                    )));
                }
                queue = outbox
                    .settled
                    .wait_timeout(queue, left)
                    .unwrap_or_else(|e| e.into_inner())
                    .0;
            }
        }
    }
}

/// The answer for a push the queue already holds.
fn found(digest: &str, class: PushClass, state: State) -> Answer {
    match state {
        State::Pending(report) | State::Sending(report) => Answer {
            status: 200,
            content_type: Some(RESULT_TYPE.to_owned()),
            body: report,
            class: Some(class),
            digest: Some(digest.to_owned()),
        },
        State::Done(stored) => Answer::stored(stored, class, digest),
    }
}
