//! The one thread that writes records, so no agent waits for the store.
//!
//! Guard answers a hook call from memory. A count of that answer is worth no write of its own: a
//! write per call holds the store while the agent's next call needs it. So the counts wait a moment
//! and go in together. Everything else is written as it comes, after the counts before it.

use std::path::Path;
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};

use rusqlite::{Connection, Transaction, TransactionBehavior};

use super::{count, Answer, Record, Stamped};

/// How long a count may wait for others.
const COUNTS_WAIT: Duration = Duration::from_secs(2);
/// How many counts may wait. One more and they are written at once.
const MOST_COUNTS: usize = 256;

#[derive(Default)]
struct Counts {
    waiting: Vec<(Answer, i64)>,
    due: Option<Instant>,
}

pub(super) fn run(records: &Receiver<Stamped>) {
    let mut counts = Counts::default();
    loop {
        let next = match counts.due {
            None => records.recv().map_err(|_| RecvTimeoutError::Disconnected),
            Some(due) => records.recv_timeout(due.saturating_duration_since(Instant::now())),
        };
        match next {
            Ok((Record::Answered(answer), at_ms)) => {
                if counts.add(answer, at_ms) {
                    counts.write();
                }
            }
            Ok((record, at_ms)) => {
                counts.write();
                record.write(at_ms);
            }
            Err(RecvTimeoutError::Timeout) => counts.write(),
            Err(RecvTimeoutError::Disconnected) => {
                counts.write();
                return;
            }
        }
    }
}

impl Counts {
    /// Keeps a count, and says whether it is time to write them.
    fn add(&mut self, answer: Answer, at_ms: i64) -> bool {
        self.waiting.push((answer, at_ms));
        let now = Instant::now();
        let due = *self.due.get_or_insert(now + COUNTS_WAIT);
        self.waiting.len() >= MOST_COUNTS || now >= due
    }

    /// Writes what waits, one transaction for each Guard home.
    fn write(&mut self) {
        self.due = None;
        let mut waiting = std::mem::take(&mut self.waiting);
        while let Some(home) = waiting.first().map(|(answer, _)| answer.guard_home.clone()) {
            let (these, others) = waiting
                .into_iter()
                .partition::<Vec<_>, _>(|(answer, _)| answer.guard_home == home);
            write_home(&home, &these);
            waiting = others;
        }
    }
}

fn write_home(home: &Path, answers: &[(Answer, i64)]) {
    if let Some(store) = super::super::open(home) {
        let _ = write_in(&store.connection, answers);
    }
}

fn write_in(connection: &Connection, answers: &[(Answer, i64)]) -> rusqlite::Result<()> {
    write_with(connection, answers, count)
}

/// `count_one` for every answer in one transaction. A full disk or a failed read can end the
/// transaction and take back every count in it, so all of them are then tried once more.
fn write_with(
    connection: &Connection,
    answers: &[(Answer, i64)],
    mut count_one: impl FnMut(&Connection, &Answer, i64) -> rusqlite::Result<()>,
) -> rusqlite::Result<()> {
    let mut last = Ok(());
    for _ in 0..2 {
        let write = Transaction::new_unchecked(connection, TransactionBehavior::Immediate)?;
        last = answers.iter().try_for_each(|(answer, at_ms)| {
            match count_one(&write, answer, *at_ms) {
                // One count that fails must not lose the others.
                Err(error) if connection.is_autocommit() => Err(error),
                _ => Ok(()),
            }
        });
        if last.is_ok() {
            return write.commit();
        }
    }
    last
}

#[cfg(test)]
mod tests {
    use super::*;

    fn answer(home: &Path) -> Answer {
        Answer {
            guard_home: home.to_path_buf(),
            harness: "claude-code".to_owned(),
            driver: "browser.playwright-mcp",
            renamed: None,
            lane: super::super::HOOK_ROUTE,
            session: None,
            held: false,
        }
    }

    #[test]
    fn a_batch_the_store_took_back_is_written_again_whole() {
        let connection = Connection::open_in_memory().unwrap();
        connection
            .execute_batch("create table counted (at integer)")
            .unwrap();
        let home = tempfile::tempdir().unwrap();
        let batch: Vec<_> = (0..4).map(|at| (answer(home.path()), at)).collect();
        let mut ends = 1;
        let mut one = |write: &Connection, _: &Answer, at: i64| {
            write.execute("insert into counted values (?1)", [at])?;
            if at == 1 {
                // A count that fails by itself leaves the others alone.
                return Err(rusqlite::Error::InvalidQuery);
            }
            if at == 2 && ends > 0 {
                ends -= 1;
                write.execute_batch("rollback")?;
                return Err(rusqlite::Error::InvalidQuery);
            }
            Ok(())
        };
        write_with(&connection, &batch, &mut one).unwrap();
        let counted: i64 = connection
            .query_row("select count(*) from counted", [], |row| row.get(0))
            .unwrap();
        assert_eq!(counted, 4);
    }

    #[test]
    fn counts_wait_and_go_in_together() {
        let home = tempfile::tempdir().unwrap();
        let store = home.path().join(crate::local_store_read::STORE_FILE_NAME);
        Connection::open(&store).unwrap();
        let now = super::super::super::now_ms();
        let mut counts = Counts::default();
        for _ in 1..MOST_COUNTS {
            assert!(!counts.add(answer(home.path()), now));
        }
        assert_eq!(std::fs::metadata(&store).unwrap().len(), 0);
        assert!(counts.add(answer(home.path()), now));
        counts.write();
        assert!(counts.due.is_none() && counts.waiting.is_empty());
        let answered: i64 = Connection::open(&store)
            .unwrap()
            .query_row("select answered from browser_route_answers", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(answered, 256);
    }

    #[test]
    fn a_count_that_waited_long_enough_is_written() {
        let home = tempfile::tempdir().unwrap();
        let mut counts = Counts {
            waiting: Vec::new(),
            due: Some(Instant::now()),
        };
        assert!(counts.add(answer(home.path()), 0));
    }
}
