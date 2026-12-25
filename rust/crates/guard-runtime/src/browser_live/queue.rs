//! The one thread that writes what browser calls did.
//!
//! Every browser call reads Guard's store, to see whether its session was stopped, and Guard counts
//! every browser call it answers. A write for each count would make a call that follows closely wait
//! for the write of the one before. So the counts wait until the calls pause, and are then written
//! together. A step of a session is still written at once, because the user sees and stops it.

use std::sync::mpsc::{sync_channel, Receiver, RecvTimeoutError, SyncSender, TrySendError};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use rusqlite::{Transaction, TransactionBehavior};

use super::call::Record;
use super::routes::Answer;

/// How many records may wait to be written. More than that are dropped, never waited for.
const MAX_WAITING: usize = 1024;
/// How long no browser call was recorded before the waiting counts are written.
const PAUSE: Duration = Duration::from_millis(250);
/// How long a count waits while calls keep coming.
const LONGEST_WAIT: Duration = Duration::from_secs(2);
/// How long a process that ends waits for the last records: less than what is kept free for that
/// after its other work.
const LAST_WRITE: Duration = Duration::from_millis(100);

/// A record and when its call happened, in milliseconds.
type Stamped = (Record, i64);

static RECORDER: OnceLock<SyncSender<Stamped>> = OnceLock::new();

/// Hands `record` to the recorder, so a session's steps are listed in the order Guard let them
/// through.
pub(super) fn push(record: Record) {
    let _ = recorder().try_send((record, super::now_ms()));
}

fn recorder() -> &'static SyncSender<Stamped> {
    RECORDER.get_or_init(|| {
        let (sender, records) = sync_channel::<Stamped>(MAX_WAITING);
        let _ = std::thread::Builder::new()
            .name("guard-browser-strip".to_owned())
            .spawn(move || run(&records));
        sender
    })
}

/// Writes the records until every sender is gone.
fn run(records: &Receiver<Stamped>) {
    let mut counts = Vec::new();
    let mut oldest: Option<Instant> = None;
    loop {
        let next = match oldest {
            None => records.recv().map_err(|_| RecvTimeoutError::Disconnected),
            Some(since) => records.recv_timeout(next_wait(since.elapsed())),
        };
        match next {
            Ok((Record::Answered(answer), at_ms)) => {
                // The AI tool's settings are read now, while they still name the server that was
                // called, and before the store is held.
                counts.push((answer.named(), at_ms));
                let since = *oldest.get_or_insert_with(Instant::now);
                if since.elapsed() < LONGEST_WAIT && counts.len() < MAX_WAITING {
                    continue;
                }
                write_counts(&mut counts);
            }
            Ok((record, at_ms)) => {
                write_counts(&mut counts);
                record.write(at_ms);
            }
            Err(RecvTimeoutError::Timeout) => write_counts(&mut counts),
            Err(RecvTimeoutError::Disconnected) => {
                write_counts(&mut counts);
                return;
            }
        }
        oldest = None;
    }
}

/// How long to wait for another record when the oldest count has waited for `age`.
fn next_wait(age: Duration) -> Duration {
    PAUSE.min(LONGEST_WAIT.saturating_sub(age))
}

/// Writes the waiting counts, those of one Guard home in one transaction.
fn write_counts(counts: &mut Vec<(Answer, i64)>) {
    while let Some((first, _)) = counts.first() {
        let guard_home = first.guard_home.clone();
        let (here, others) = std::mem::take(counts)
            .into_iter()
            .partition::<Vec<_>, _>(|(answer, _)| answer.guard_home == guard_home);
        *counts = others;
        let Some(store) = super::open(&guard_home) else {
            continue;
        };
        let Ok(write) =
            Transaction::new_unchecked(&store.connection, TransactionBehavior::Immediate)
        else {
            continue;
        };
        for (answer, at_ms) in &here {
            // A count that fails must not undo the others.
            let _ = answer.write_unless_forgotten(&write, *at_ms);
        }
        let _ = write.commit();
    }
}

/// Writes what is still waiting before this process ends. Bounded, so a busy store cannot hold up
/// a stop.
pub(crate) fn finish() {
    let _ = written_within(LAST_WRITE);
}

/// The same, but never past `deadline`, for a stop whose other work may have used the time.
pub(crate) fn finish_by(deadline: Instant) {
    let left = deadline.saturating_duration_since(Instant::now());
    let _ = written_within(LAST_WRITE.min(left));
}

/// Whether everything recorded before now was written within `limit`.
pub(super) fn written_within(limit: Duration) -> bool {
    let Some(recorder) = RECORDER.get() else {
        return true;
    };
    let (done, written) = sync_channel(1);
    let deadline = Instant::now() + limit;
    let mut barrier = (Record::Barrier(done), 0);
    loop {
        match recorder.try_send(barrier) {
            Ok(()) => break,
            Err(TrySendError::Full(record)) if Instant::now() < deadline => {
                barrier = record;
                std::thread::sleep(Duration::from_millis(1));
            }
            Err(_) => return false,
        }
    }
    written
        .recv_timeout(deadline.saturating_duration_since(Instant::now()))
        .is_ok()
}

#[cfg(test)]
#[path = "../browser_live_queue_tests.rs"]
mod tests;
