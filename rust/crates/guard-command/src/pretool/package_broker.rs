//! Whether the egress broker judges a package runner's downloads for the
//! call being decided (GSB-T183).
//!
//! With the broker in force for the harness and package verdicts on, a
//! runner that fetches its tool from the registry meets the same verdict
//! inside the workspace sandbox that every other download there meets: a
//! lockfile pin or a cached verdict lets it through, and anything else is
//! held for the person or refused. The classifier then routes such a runner
//! to the sandbox instead of its own package review. With either off, or
//! when the runtime registered no reader, the runner keeps its review.
//!
//! The runtime owns the broker's gate file, so it registers the reader;
//! this crate only asks it once per decision.

use std::cell::Cell;
use std::marker::PhantomData;
use std::path::Path;
use std::sync::OnceLock;

/// Reads whether the broker judges package downloads for a harness under a
/// Guard home.
pub type Reader = fn(&Path, &str) -> bool;

static READER: OnceLock<Reader> = OnceLock::new();

thread_local! {
    static JUDGES: Cell<bool> = const { Cell::new(false) };
}

/// Record the process's reader. The first call wins.
pub fn register(reader: Reader) {
    let _ = READER.set(reader);
}

/// Restores the previous answer when the decision it covers ends.
pub(crate) struct Scope {
    previous: bool,
    _thread: PhantomData<*const ()>,
}

impl Drop for Scope {
    fn drop(&mut self) {
        JUDGES.with(|judges| judges.set(self.previous));
    }
}

/// Answer for the decision about to run on this thread.
pub(crate) fn scope(guard_home: Option<&str>, harness: &str) -> Scope {
    let judges = guard_home
        .filter(|home| !home.trim().is_empty())
        .zip(READER.get())
        .is_some_and(|(home, reader)| reader(Path::new(home), harness));
    scoped(judges)
}

fn scoped(judges: bool) -> Scope {
    let previous = JUDGES.with(|cell| cell.replace(judges));
    Scope {
        previous,
        _thread: PhantomData,
    }
}

/// Whether the decision running on this thread routes a fetching runner to
/// the broker.
pub(crate) fn judges_fetches() -> bool {
    JUDGES.with(Cell::get)
}

pub use super::workspace_contained::runner::ShimFetch;

/// What a package shim's runner would fetch, or `None` when it fetches
/// nothing. See `workspace_contained_runner::shim_registry_fetch`.
pub fn shim_registry_fetch(
    command: &[String],
    cwd: &Path,
    home: Option<&str>,
) -> Option<ShimFetch> {
    super::workspace_contained::runner::shim_registry_fetch(command, cwd, home)
}
