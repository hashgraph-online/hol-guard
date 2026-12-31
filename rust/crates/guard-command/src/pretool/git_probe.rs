//! Bounded, non-interactive Git metadata probes.
use std::cell::RefCell;
use std::ffi::OsString;
use std::io::Read;
use std::path::PathBuf;
use std::process::{Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use super::windows_container;
use super::workspace_contained::entry::budget as entry_budget;

#[path = "git_probe_repository.rs"]
mod repository;
pub(super) use repository::{bisect_log_inert, repository_inert};
#[path = "git_probe_ahead.rs"]
pub(super) mod ahead;

/// Wall-clock budget for one configuration probe. A loaded host can need more
/// than a second for the config, attribute and index queries together; the
/// caller's overall deadline still caps it and an expired probe still reviews.
pub(super) const PROBE_BUDGET: Duration = Duration::from_secs(5);

/// The same while a test answers for the host, so that a busy machine does
/// not change the decision the test sees.
const TEST_PROBE_BUDGET: Duration = Duration::from_secs(60);

/// Time a probe leaves on the hook's deadline. The extension check runs after
/// the probes on the same deadline, so a probe that took all of it turned a
/// slow `git status` into a timed-out check instead of an unanswered probe,
/// and only the second one can be contained.
pub(super) const HOOK_RESERVE: Duration = Duration::from_millis(200);

/// When a probe started now has to stop: within its own budget, and early
/// enough that the work after it still fits inside the caller's deadline.
pub(super) fn probe_deadline(deadline: Option<Instant>) -> Instant {
    let budget = Instant::now()
        + if windows_container::answered_for_the_host() {
            TEST_PROBE_BUDGET
        } else {
            PROBE_BUDGET
        };
    // A probe asked for by the contained-entry screens stops with them.
    let budget = entry_budget::within(Some(budget)).unwrap_or(budget);
    deadline.map_or(budget, |limit| {
        budget.min(limit.checked_sub(HOOK_RESERVE).unwrap_or(limit))
    })
}

/// Whether a probe started now would already be past its stopping point, so
/// a proof that needed one gave up for want of time rather than on what it
/// found. Without a caller deadline there is always time.
pub(super) fn probe_budget_spent(deadline: Option<Instant>) -> bool {
    deadline.is_some_and(|limit| probe_deadline(Some(limit)) <= Instant::now())
}

/// Index and path listings stay bounded, but large enough for repositories
/// with a few hundred thousand tracked files.
pub(super) const LISTING_LIMIT: u64 = 16 * 1024 * 1024;

pub(super) type MemoKey = (String, Vec<String>, Option<String>, Option<String>, bool);
type Memo = Option<Vec<(MemoKey, Option<bool>)>>;

/// The program, arguments, explicit environment, directory and output bound
/// of one query. Every query starts from [`copy_command`], so the environment
/// is always cleared first and these parts describe the whole process.
type QueryKey = (
    OsString,
    Vec<OsString>,
    Vec<(OsString, Option<OsString>)>,
    Option<PathBuf>,
    u64,
);
type Queries = Option<Vec<(QueryKey, (ExitStatus, Vec<u8>))>>;

thread_local! {
    static MEMO: RefCell<Memo> = const { RefCell::new(None) };
    static QUERIES: RefCell<Queries> = const { RefCell::new(None) };
}

#[cfg(test)]
thread_local! {
    static SPAWNS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Git processes this thread started, for tests that count probe spawns.
#[cfg(all(test, unix))]
pub(super) fn spawns() -> usize {
    SPAWNS.with(std::cell::Cell::get)
}

/// Records a Git process started outside [`spawn_output`], such as the
/// filter proof's attribute queries.
#[cfg(test)]
pub(super) fn count_spawn() {
    SPAWNS.with(|spawns| spawns.set(spawns.get() + 1));
}

/// Lets every proof within one evaluation share a single probe of each Git
/// segment, and a single run of each identical metadata query. Both memos are
/// dropped when `evaluate` returns, so the next evaluation inspects the
/// repository and its configuration again.
pub(crate) fn with_memo<T>(evaluate: impl FnOnce() -> T) -> T {
    struct Restore(Memo, Queries);
    impl Drop for Restore {
        fn drop(&mut self) {
            MEMO.with(|memo| *memo.borrow_mut() = self.0.take());
            QUERIES.with(|queries| *queries.borrow_mut() = self.1.take());
        }
    }
    let _restore = Restore(
        MEMO.with(|memo| memo.replace(Some(Vec::new()))),
        QUERIES.with(|queries| queries.replace(Some(Vec::new()))),
    );
    super::config_memo::scoped(evaluate)
}

/// Whether a proof earlier in this evaluation already settled `key` as safe.
/// Outside an evaluation scope nothing is recorded, so this stays false.
pub(super) fn proven(key: &MemoKey) -> bool {
    MEMO.with(|memo| {
        memo.borrow().as_ref().is_some_and(|entries| {
            entries
                .iter()
                .any(|(entry, value)| entry == key && *value == Some(true))
        })
    })
}

pub(super) fn memoized(key: MemoKey, probe: impl FnOnce() -> Option<bool>) -> Option<bool> {
    let cached = MEMO.with(|memo| {
        memo.borrow().as_ref().map(|entries| {
            entries
                .iter()
                .find(|(entry, _)| *entry == key)
                .map(|(_, value)| *value)
        })
    });
    match cached {
        Some(Some(value)) => value,
        Some(None) => {
            let value = probe();
            // The screens' limit is not the ordinary decision's: a proof they
            // cut short is asked again.
            if value.is_none() && entry_budget::spent() {
                return value;
            }
            MEMO.with(|memo| {
                if let Some(entries) = memo.borrow_mut().as_mut() {
                    entries.push((key, value));
                }
            });
            value
        }
        None => probe(),
    }
}

/// Runs a read-only metadata query built by [`copy_command`]. Within one
/// evaluation an identical query that already completed is answered from
/// memory: nothing the hook evaluates runs in between, so Git would print the
/// same bytes again. A query that failed or timed out is never remembered, and
/// an expired deadline still refuses before the memo is consulted.
pub(super) fn output(
    command: &mut Command,
    deadline: Instant,
    limit: u64,
) -> Option<(ExitStatus, Vec<u8>)> {
    match output_bounded(command, deadline, limit) {
        Bounded::Completed(status, bytes) => Some((status, bytes)),
        Bounded::Overflow | Bounded::Failed => None,
    }
}

/// [`output`], keeping an over-bound reply apart from a query that failed.
pub(super) fn output_bounded(command: &mut Command, deadline: Instant, limit: u64) -> Bounded {
    if Instant::now() >= deadline {
        return Bounded::Failed;
    }
    let key = query_key(command, limit);
    if let Some((status, bytes)) = remembered(&key) {
        return Bounded::Completed(status, bytes);
    }
    let result = match spawn_output(command, deadline, limit) {
        Bounded::Completed(status, bytes) => (status, bytes),
        other => return other,
    };
    remember(key, result.clone());
    Bounded::Completed(result.0, result.1)
}

fn query_key(command: &Command, limit: u64) -> QueryKey {
    (
        command.get_program().to_owned(),
        command.get_args().map(ToOwned::to_owned).collect(),
        command
            .get_envs()
            .map(|(name, value)| (name.to_owned(), value.map(ToOwned::to_owned)))
            .collect(),
        command.get_current_dir().map(ToOwned::to_owned),
        limit,
    )
}

fn remembered(key: &QueryKey) -> Option<(ExitStatus, Vec<u8>)> {
    QUERIES.with(|queries| {
        let queries = queries.borrow();
        let mut entries = queries.as_ref()?.iter();
        let (_, result) = entries.find(|(entry, _)| entry == key)?;
        Some(result.clone())
    })
}

fn remember(key: QueryKey, result: (ExitStatus, Vec<u8>)) {
    QUERIES.with(|queries| {
        if let Some(entries) = queries.borrow_mut().as_mut() {
            entries.push((key, result));
        }
    });
}

/// What one bounded query answered.
///
/// A caller that only needs the bytes reads [`output`]. A caller whose
/// decision turns on *why* it has no bytes needs the three cases apart: Git
/// answering with more than the caller's bound is not Git failing to answer.
pub(super) enum Bounded {
    /// Git ran to completion and its reply fitted the caller's bound.
    Completed(ExitStatus, Vec<u8>),
    /// Git ran and wrote more than the caller's bound, so none of the reply
    /// was read. Git itself had no trouble producing it.
    Overflow,
    /// Git could not be started, was killed at the deadline, or its output
    /// could not be read.
    Failed,
}

fn spawn_output(command: &mut Command, deadline: Instant, limit: u64) -> Bounded {
    #[cfg(test)]
    count_spawn();
    run_bounded(command, deadline, limit)
}

fn run_bounded(command: &mut Command, deadline: Instant, limit: u64) -> Bounded {
    let child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn();
    let Ok(mut child) = child else {
        return Bounded::Failed;
    };
    let Some(stdout) = child.stdout.take() else {
        return Bounded::Failed;
    };
    // One byte past the bound is read deliberately: it is what tells a reply
    // that exactly fills the bound from one that overran it.
    let reader = std::thread::spawn(move || {
        let mut bytes = Vec::new();
        stdout.take(limit + 1).read_to_end(&mut bytes).ok()?;
        Some(bytes)
    });
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(1)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
    };
    let Ok(Some(bytes)) = reader.join() else {
        return Bounded::Failed;
    };
    // A killed process is a failure however much it had written first: the
    // reply in hand is a prefix, and a helper may sit in the part never read.
    let Some(status) = status else {
        return Bounded::Failed;
    };
    if bytes.len() > limit as usize {
        return Bounded::Overflow;
    }
    Bounded::Completed(status, bytes)
}

fn submodules_ignored(arguments: &[String]) -> bool {
    arguments
        .iter()
        .skip(1)
        .take_while(|arg| arg.as_str() != "--")
        .filter_map(|arg| {
            if arg == "--ignore-submodules" {
                Some(true)
            } else {
                arg.strip_prefix("--ignore-submodules=")
                    .map(|value| value == "all")
            }
        })
        .last()
        == Some(true)
}

/// Every entry of the index, listed from the root of the work tree.
fn index_listing(base: &Command) -> Option<Command> {
    let mut index = copy_command(base)?;
    // Inspect index metadata with fsmonitor and paging explicitly disabled.
    index.args([
        "-c",
        "core.fsmonitor=false",
        "--no-pager",
        "ls-files",
        "--stage",
        "-z",
        "--",
        ":/",
    ]);
    Some(index)
}

pub(super) fn submodules_are_inert(
    base: &Command,
    arguments: &[String],
    deadline: Instant,
) -> Option<bool> {
    if submodules_ignored(arguments) {
        return Some(true);
    }
    let (status, bytes) = output(&mut index_listing(base)?, deadline, LISTING_LIMIT)?;
    if !status.success() {
        // Outside any repository there is no index and no gitlink. Any other
        // listing failure (a corrupt index, a timeout) stays unproven.
        return outside_repository(base, deadline)?.then_some(true);
    }
    // Gitlinks may launch children whose local configuration is unprobed.
    Some(
        bytes
            .split(|byte| *byte == 0)
            .filter(|record| !record.is_empty())
            .all(|record| {
                [b"100644 ", b"100755 ", b"120000 "]
                    .iter()
                    .any(|mode| record.starts_with(*mode))
            }),
    )
}

/// Whether Git, in the same environment and directory, finds no repository.
fn outside_repository(base: &Command, deadline: Instant) -> Option<bool> {
    let mut lookup = copy_command(base)?;
    lookup.args(["--no-pager", "rev-parse", "--git-dir"]);
    let (status, _) = output(&mut lookup, deadline, 4096)?;
    Some(status.code() == Some(128))
}

/// Copy only the explicit lookup environment and directory, never ambient state.
pub(super) fn copy_command(base: &Command) -> Option<Command> {
    let mut command = Command::new(base.get_program());
    command.args(base.get_args()).env_clear();
    for (key, value) in base.get_envs() {
        if let Some(value) = value {
            command.env(key, value);
        }
    }
    command.current_dir(base.get_current_dir()?);
    Some(command)
}

#[cfg(test)]
mod tests {
    use super::{memoized, probe_budget_spent, with_memo, HOOK_RESERVE};
    use std::cell::Cell;
    use std::time::{Duration, Instant};

    #[test]
    fn the_probe_budget_is_spent_once_only_the_hook_reserve_is_left() {
        assert!(!probe_budget_spent(None));
        assert!(!probe_budget_spent(Some(
            Instant::now() + Duration::from_secs(30)
        )));
        assert!(probe_budget_spent(Some(Instant::now() + HOOK_RESERVE / 2)));
        assert!(probe_budget_spent(Some(Instant::now())));
    }

    fn key(argument: &str) -> super::MemoKey {
        (
            "git".into(),
            vec!["status".into(), argument.into()],
            Some("/home".into()),
            Some("/home/repo".into()),
            false,
        )
    }

    #[test]
    fn one_evaluation_probes_each_segment_once() {
        let runs = Cell::new(0);
        let probe = |value| {
            runs.set(runs.get() + 1);
            value
        };
        with_memo(|| {
            assert_eq!(memoized(key("--short"), || probe(Some(true))), Some(true));
            assert_eq!(memoized(key("--short"), || probe(Some(false))), Some(true));
            assert_eq!(memoized(key("--long"), || probe(None)), None);
            assert_eq!(memoized(key("--long"), || probe(Some(true))), None);
        });
        assert_eq!(runs.get(), 2);
    }

    #[test]
    fn later_evaluations_probe_again() {
        let runs = Cell::new(0);
        let probe = || {
            runs.set(runs.get() + 1);
            Some(true)
        };
        with_memo(|| memoized(key("--short"), probe));
        with_memo(|| memoized(key("--short"), probe));
        memoized(key("--short"), probe);
        memoized(key("--short"), probe);
        assert_eq!(runs.get(), 4);
    }

    #[test]
    fn nested_scope_restores_the_outer_memo() {
        let runs = Cell::new(0);
        let probe = || {
            runs.set(runs.get() + 1);
            Some(true)
        };
        with_memo(|| {
            memoized(key("--short"), probe);
            with_memo(|| memoized(key("--short"), probe));
            memoized(key("--short"), probe);
        });
        assert_eq!(runs.get(), 2);
    }

    #[cfg(unix)]
    fn query(text: &str, marker: Option<&str>) -> Option<(std::process::ExitStatus, Vec<u8>)> {
        let mut base = std::process::Command::new("/bin/sh");
        base.current_dir("/");
        if let Some(marker) = marker {
            base.env("MARKER", marker);
        }
        let mut command = super::copy_command(&base)?;
        command.args(["-c", &format!("printf %s \"{text}$MARKER\"")]);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        super::output(&mut command, deadline, 4096)
    }

    #[cfg(unix)]
    #[test]
    fn one_evaluation_runs_each_identical_query_once() {
        let before = super::spawns();
        let (first, repeated, other, marked) = with_memo(|| {
            (
                query("a", None),
                query("a", None),
                query("b", None),
                query("a", Some("!")),
            )
        });
        assert_eq!(super::spawns() - before, 3);
        assert_eq!(
            first.as_ref().map(|(_, bytes)| bytes.as_slice()),
            Some(&b"a"[..])
        );
        assert_eq!(first, repeated);
        assert_eq!(other.map(|(_, bytes)| bytes), Some(b"b".to_vec()));
        assert_eq!(marked.map(|(_, bytes)| bytes), Some(b"a!".to_vec()));
    }

    #[cfg(unix)]
    #[test]
    fn queries_outside_or_across_evaluations_run_again() {
        let before = super::spawns();
        with_memo(|| query("a", None));
        with_memo(|| query("a", None));
        query("a", None);
        query("a", None);
        assert_eq!(super::spawns() - before, 4);
    }

    #[cfg(unix)]
    #[test]
    fn an_expired_deadline_refuses_before_the_memo() {
        with_memo(|| {
            assert!(query("a", None).is_some());
            let mut command =
                super::copy_command(std::process::Command::new("/bin/sh").current_dir("/"))
                    .unwrap();
            command.args(["-c", "printf %s \"a$MARKER\""]);
            let before = super::spawns();
            assert!(super::output(&mut command, std::time::Instant::now(), 4096).is_none());
            assert_eq!(super::spawns(), before);
        });
    }
}
