//! Repository questions asked while another proof is still running.
//!
//! A status or a working-tree diff is proven by several Git queries that do
//! not depend on one another. On a busy machine starting one process can take
//! several hundred milliseconds, so asking them one after another could spend
//! the hook's whole deadline and send an ordinary `git status` to review.
//!
//! Nothing is decided here. The answers go into the same memo a completed
//! query already goes into, and the proof that needs one still asks for it,
//! reads it and refuses on it as before. A query that failed, was cut off or
//! wrote too much is not kept, so the proof asks again.

use super::{Bounded, QueryKey, LISTING_LIMIT, QUERIES};
use std::process::Command;
use std::thread::JoinHandle;
use std::time::Instant;

/// Queries under way beside the caller. Dropping it waits for them, so no
/// Git process outlives the evaluation that started it.
pub(in crate::pretool) struct Ahead(Vec<(QueryKey, JoinHandle<Bounded>)>);

/// Starts the index and repository queries [`super::repository_inert`] will
/// ask for `operation`. Only for a configuration already known to start no
/// monitor through the queries and to fetch no missing object. Outside an
/// evaluation there is no memo to answer from, so nothing is started.
pub(in crate::pretool) fn ask(
    base: &Command,
    operation: &str,
    arguments: &[String],
    deadline: Instant,
) -> Ahead {
    if !matches!(operation, "status" | "diff") || QUERIES.with(|memo| memo.borrow().is_none()) {
        return Ahead(Vec::new());
    }
    let index = (!super::submodules_ignored(arguments))
        .then(|| super::index_listing(base))
        .flatten()
        .map(|command| (command, LISTING_LIMIT));
    let paths = super::repository::paths_query(base, true, true)
        .map(|command| (command, super::repository::PATH_LIMIT));
    Ahead(
        [index, paths]
            .into_iter()
            .flatten()
            .filter_map(|(command, limit)| start(command, deadline, limit))
            .collect(),
    )
}

fn start(
    mut command: Command,
    deadline: Instant,
    limit: u64,
) -> Option<(QueryKey, JoinHandle<Bounded>)> {
    let key = super::query_key(&command, limit);
    if Instant::now() >= deadline || super::remembered(&key).is_some() {
        return None;
    }
    #[cfg(test)]
    super::count_spawn();
    let query = std::thread::Builder::new()
        .spawn(move || super::run_bounded(&mut command, deadline, limit))
        .ok()?;
    Some((key, query))
}

impl Drop for Ahead {
    fn drop(&mut self) {
        for (key, query) in self.0.drain(..) {
            if let Ok(Bounded::Completed(status, bytes)) = query.join() {
                super::remember(key, (status, bytes));
            }
        }
    }
}

#[cfg(all(test, unix))]
#[path = "git_probe_ahead_tests.rs"]
mod tests;
