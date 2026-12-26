//! The one thread that writes what browser calls did.
//!
//! Every browser call reads Guard's store, to see whether its session was stopped, and Guard counts
//! every browser call it answers. A write for each count would make a call that follows closely wait
//! for the write of the one before. So the counts wait until the calls pause, and are then written
//! together. A step of a session is still written at once, because the user sees and stops it.

use std::path::Path;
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

/// A count that waits to be written.
struct Waiting {
    answer: Answer,
    at_ms: i64,
    /// Whether the store did not take it once. The second time it is dropped, so a store that
    /// stays broken cannot fill the queue.
    retried: bool,
}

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
    // When the waiting counts are written at the latest.
    let mut write_by: Option<Instant> = None;
    loop {
        let next = match write_by {
            None => records.recv().map_err(|_| RecvTimeoutError::Disconnected),
            Some(end) => records.recv_timeout(next_wait(end)),
        };
        match next {
            Ok((Record::Answered(answer), at_ms)) => {
                // The AI tool's settings are read now, while they still name the server that was
                // called, and before the store is held.
                counts.push(Waiting {
                    answer: answer.named(),
                    at_ms,
                    retried: false,
                });
                let call = called(at_ms);
                let end = *write_by.get_or_insert(call + LONGEST_WAIT);
                // After that time, calls made before it are still added, so a queue that built up
                // goes into one write. A later call ends the wait, so new ones cannot extend it.
                if counts.len() < MAX_WAITING && call < end {
                    continue;
                }
                write_counts(&mut counts);
            }
            Ok((barrier @ Record::Barrier(_), at_ms)) => {
                write_all(&mut counts);
                barrier.write(at_ms);
            }
            Ok((record, at_ms)) => {
                write_counts(&mut counts);
                record.write(at_ms);
            }
            Err(RecvTimeoutError::Timeout) => write_counts(&mut counts),
            Err(RecvTimeoutError::Disconnected) => {
                write_all(&mut counts);
                return;
            }
        }
        // What the store did not take is tried once more, after a pause at the latest.
        write_by = (!counts.is_empty()).then(|| Instant::now() + PAUSE);
    }
}

/// When the call of a count was made, which is earlier than now when the recorder was busy. Never
/// more than `LONGEST_WAIT` ago, so a changed clock does no harm.
fn called(at_ms: i64) -> Instant {
    let now = Instant::now();
    let age = u64::try_from(super::now_ms().saturating_sub(at_ms)).unwrap_or(0);
    now.checked_sub(LONGEST_WAIT.min(Duration::from_millis(age)))
        .unwrap_or(now)
}

/// How long to wait for another record when the waiting counts are written by `end`.
fn next_wait(end: Instant) -> Duration {
    PAUSE.min(end.saturating_duration_since(Instant::now()))
}

/// Writes the waiting counts and at once retries those the store did not take, so none is left
/// when someone waits for them.
fn write_all(counts: &mut Vec<Waiting>) {
    write_counts(counts);
    write_counts(counts);
}

/// Writes the waiting counts, those of one Guard home in one transaction. Keeps those the store did
/// not take the first time.
fn write_counts(counts: &mut Vec<Waiting>) {
    let mut kept = Vec::new();
    while let Some(first) = counts.first() {
        let guard_home = first.answer.guard_home.clone();
        let (here, others) = std::mem::take(counts)
            .into_iter()
            .partition::<Vec<_>, _>(|count| count.answer.guard_home == guard_home);
        *counts = others;
        if write_together(&guard_home, &here).is_none() {
            kept.extend(
                here.into_iter()
                    .filter(|count| !count.retried)
                    .map(|count| Waiting {
                        retried: true,
                        ..count
                    }),
            );
        }
    }
    *counts = kept;
}

/// Writes `counts` in one transaction. `None` when none of them was written.
fn write_together(guard_home: &Path, counts: &[Waiting]) -> Option<()> {
    let store = super::open(guard_home)?;
    let write =
        Transaction::new_unchecked(&store.connection, TransactionBehavior::Immediate).ok()?;
    for count in counts {
        // A count that fails must not undo the others.
        let _ = count.answer.write_unless_forgotten(&write, count.at_ms);
    }
    write.commit().ok()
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
