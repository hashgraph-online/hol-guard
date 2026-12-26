//! In-process copies of Guard's own approval-enrollment keychain items.
//!
//! The resident reads the approval secure state on every evaluation. Each read
//! was a full `SecItemCopyMatching`, which opens the login keychain in the
//! keychain service (`securityd`). That service serves every program on the
//! Mac from one bounded pool of threads. While it waits on an unlock dialog it
//! holds the keychain's lock, so every other read of that keychain parks a
//! thread behind the dialog. A busy resident, plus every test resident on the
//! machine, filled the pool. `securityd` then stopped answering anyone and
//! aborted, came back with the keychain locked, and started over.
//!
//! Only Guard writes these items. Each write posts a Darwin notification that
//! every Guard process watches, and a process drops its copies when it sees
//! one. So a copy is current unless something outside Guard edited or deleted
//! the item, or took away this process's access to it. No notice covers that,
//! so it is the one case where a copy can outlive the item: for at most
//! `MAX_COPY_AGE`, after which the next read asks the keychain again. That is
//! a deliberate trade. Asking the keychain on every evaluation is what wedged
//! it, and a change made outside Guard needs keychain access already.
//!
//! A read that reaches the keychain and fails drops the copy and fails closed,
//! as it did before: the copy is never served in place of an item the keychain
//! has just refused to return.
//!
//! Writes never trust a copy. Callers update these items read-modify-write
//! inside the approval transition lock, so before storing, the cache reads the
//! item afresh and refuses the write when it differs from what that same
//! operation last read or stored. Each locked operation keeps its own record
//! of what it saw, so a read elsewhere in the process (one that skips the
//! lock) cannot move the value a write is checked against. A lost or late
//! notification can therefore leave a reader on an old value for at most
//! `MAX_COPY_AGE`, but it can never make a write replace newer state, such as
//! consumed claims, with that old value.

use std::collections::HashMap;
#[cfg(target_os = "macos")]
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// Posted after every write; watched before every cached read.
#[cfg(target_os = "macos")]
const CHANGE_NOTICE: &str = "org.hashgraphonline.hol-guard.native-approval-enrollment.changed";
/// Longest a copy is used without a fresh read, for edits made outside Guard.
const MAX_COPY_AGE: Duration = Duration::from_secs(60);
/// Returned when a write was derived from a value that is no longer current.
const STALE_WRITE: &str = "native_approval_secure_state_unavailable";

/// What a cache needs from the platform: the change signal.
pub(crate) trait ChangeSignal {
    /// Whether another write may have happened since the last call.
    fn changed(&mut self) -> bool;
    /// Tells every process that this one wrote.
    fn post(&mut self);
}

#[derive(Debug, Clone)]
struct Copy {
    value: Option<String>,
    read_at: Instant,
}

/// The value an operation last saw for each item, read or written, so a write
/// can check it was derived from the item's current value.
pub(crate) type Seen = HashMap<(String, usize), Option<String>>;

pub(crate) struct SecretCache<S> {
    signal: S,
    copies: HashMap<(String, usize), Copy>,
    /// What reads and writes outside any locked operation saw.
    served: Seen,
}

impl<S: ChangeSignal> SecretCache<S> {
    pub(crate) fn new(signal: S) -> Self {
        Self {
            signal,
            copies: HashMap::new(),
            served: HashMap::new(),
        }
    }

    fn drop_copies_after_a_change(&mut self) {
        if self.signal.changed() {
            self.copies.clear();
        }
    }

    /// Runs `body` with `operation`'s record, or the process-wide one.
    fn with_seen<T>(
        &mut self,
        operation: Option<&mut Seen>,
        body: impl FnOnce(&mut Self, &mut Seen) -> T,
    ) -> T {
        match operation {
            Some(seen) => body(self, seen),
            None => {
                let mut seen = std::mem::take(&mut self.served);
                let result = body(self, &mut seen);
                self.served = seen;
                result
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn read(
        &mut self,
        account: &str,
        max_bytes: usize,
        now: Instant,
        load: impl FnOnce() -> Result<Option<String>, String>,
    ) -> Result<Option<String>, String> {
        self.read_in(None, account, max_bytes, now, load)
    }

    /// Reads `account`, recording what it returned in the process-wide record
    /// and, inside a locked operation, in that operation's record too.
    pub(crate) fn read_in(
        &mut self,
        operation: Option<&mut Seen>,
        account: &str,
        max_bytes: usize,
        now: Instant,
        load: impl FnOnce() -> Result<Option<String>, String>,
    ) -> Result<Option<String>, String> {
        let key = (account.to_owned(), max_bytes);
        let result = self.read_copy_or_load(&key, now, load);
        if let Ok(value) = &result {
            if let Some(seen) = operation {
                seen.insert(key.clone(), value.clone());
            }
            // Writes made outside any operation, such as the sign-count
            // advance, are checked against the latest read, locked or not.
            self.served.insert(key, value.clone());
        }
        result
    }

    fn read_copy_or_load(
        &mut self,
        key: &(String, usize),
        now: Instant,
        load: impl FnOnce() -> Result<Option<String>, String>,
    ) -> Result<Option<String>, String> {
        self.drop_copies_after_a_change();
        if let Some(copy) = self.copies.get(key) {
            if now.saturating_duration_since(copy.read_at) < MAX_COPY_AGE {
                return Ok(copy.value.clone());
            }
        }
        match load() {
            Ok(value) => {
                self.copies.insert(
                    key.clone(),
                    Copy {
                        value: value.clone(),
                        read_at: now,
                    },
                );
                Ok(value)
            }
            Err(error) => {
                self.copies.remove(key);
                Err(error)
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn write(
        &mut self,
        account: &str,
        value: &str,
        max_bytes: usize,
        load: impl FnMut(usize) -> Result<Option<String>, String>,
        store: impl FnOnce() -> Result<(), String>,
    ) -> Result<(), String> {
        self.write_in(None, account, value, max_bytes, load, store)
    }

    /// Writes `value` to `account` with `store`, checked against what
    /// `operation` saw. `load` reads the item afresh, without a copy, at the
    /// given size limit.
    pub(crate) fn write_in(
        &mut self,
        operation: Option<&mut Seen>,
        account: &str,
        value: &str,
        max_bytes: usize,
        load: impl FnMut(usize) -> Result<Option<String>, String>,
        store: impl FnOnce() -> Result<(), String>,
    ) -> Result<(), String> {
        let in_operation = operation.is_some();
        let result = self.with_seen(operation, |cache, seen| {
            cache.write_checked(seen, account, value, max_bytes, load, store)
        });
        if in_operation {
            // Keep the process-wide record in step with what this write left
            // behind, so the next write outside an operation is checked too.
            self.served
                .retain(|(seen_account, _), _| seen_account != account);
            if result.is_ok() {
                let stored = Some(value.trim().to_owned());
                self.served.insert((account.to_owned(), max_bytes), stored);
            }
        }
        result
    }

    fn write_checked(
        &mut self,
        seen: &mut Seen,
        account: &str,
        value: &str,
        max_bytes: usize,
        mut load: impl FnMut(usize) -> Result<Option<String>, String>,
        store: impl FnOnce() -> Result<(), String>,
    ) -> Result<(), String> {
        let expected: Vec<(usize, Option<String>)> = seen
            .iter()
            .filter(|((served_account, _), _)| served_account == account)
            .map(|((_, limit), value)| (*limit, value.clone()))
            .collect();
        let mut limits = vec![max_bytes];
        for (limit, seen_value) in expected {
            let current = match load(limit) {
                Ok(current) => current,
                Err(error) => {
                    self.forget(seen, account);
                    return Err(error);
                }
            };
            if current != seen_value {
                // Another process wrote after this one read, and its notice
                // has not arrived. The caller's new value was built on the old
                // one, so storing it would undo that write.
                self.forget(seen, account);
                return Err(STALE_WRITE.to_owned());
            }
            limits.push(limit);
        }
        let result = store();
        // Success or not, no copy is known to be current any more. The post
        // also reaches this process's own watch, so the next read here loads
        // the item afresh, and so does a read in every other Guard process.
        self.forget(seen, account);
        if result.is_ok() {
            // The next write to this item, even with no read in between, is
            // checked against what this one stored. Reads trim the item.
            let stored = Some(value.trim().to_owned());
            for limit in limits {
                seen.insert((account.to_owned(), limit), stored.clone());
            }
        }
        self.signal.post();
        result
    }

    /// Drops every copy, and what `seen` holds of `account`. What it holds of
    /// other items stays, so their next writes are still checked.
    fn forget(&mut self, seen: &mut Seen, account: &str) {
        self.copies.clear();
        seen.retain(|(seen_account, _), _| seen_account != account);
    }
}

#[cfg(target_os = "macos")]
mod platform {
    use super::{ChangeSignal, SecretCache, Seen, CHANGE_NOTICE};
    use std::cell::RefCell;
    use std::sync::{Mutex, OnceLock};
    use std::time::Duration;

    /// How long a write waits for its notification to be published.
    const POST_WAIT: Duration = Duration::from_secs(2);

    pub(super) struct DarwinSignal {
        watch: Option<guard_seatbelt::ChangeWatch>,
    }

    impl ChangeSignal for DarwinSignal {
        fn changed(&mut self) -> bool {
            if self.watch.is_none() {
                self.watch = guard_seatbelt::ChangeWatch::register(CHANGE_NOTICE);
            }
            // With no watch this process cannot learn of writes elsewhere, so
            // it never keeps a copy.
            self.watch.as_ref().is_none_or(|watch| watch.changed())
        }

        fn post(&mut self) {
            if self.watch.is_none() {
                self.watch = guard_seatbelt::ChangeWatch::register(CHANGE_NOTICE);
            }
            match self.watch.as_ref() {
                Some(watch) => {
                    let _ = watch.post_and_wait(CHANGE_NOTICE, POST_WAIT);
                }
                None => {
                    let _ = guard_seatbelt::post_change(CHANGE_NOTICE);
                }
            }
        }
    }

    thread_local! {
        /// What the locked operation running on this thread has seen.
        pub(super) static OPERATION: RefCell<Option<Seen>> = const { RefCell::new(None) };
    }

    /// Ends this thread's operation record when the operation returns or
    /// unwinds.
    pub(super) struct OperationScope;

    impl Drop for OperationScope {
        fn drop(&mut self) {
            OPERATION.with(|operation| *operation.borrow_mut() = None);
        }
    }

    pub(super) fn cache() -> &'static Mutex<SecretCache<DarwinSignal>> {
        static CACHE: OnceLock<Mutex<SecretCache<DarwinSignal>>> = OnceLock::new();
        CACHE.get_or_init(|| Mutex::new(SecretCache::new(DarwinSignal { watch: None })))
    }
}

#[cfg(target_os = "macos")]
fn locked<S>(cache: &Mutex<SecretCache<S>>) -> MutexGuard<'_, SecretCache<S>> {
    cache
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Reads `account` through this process's copy, loading it with `load` when
/// there is no current copy.
#[cfg(target_os = "macos")]
pub(crate) fn cached_read(
    account: &str,
    max_bytes: usize,
    load: impl FnOnce() -> Result<Option<String>, String>,
) -> Result<Option<String>, String> {
    platform::OPERATION.with(|operation| {
        locked(platform::cache()).read_in(
            operation.borrow_mut().as_mut(),
            account,
            max_bytes,
            Instant::now(),
            load,
        )
    })
}

/// Writes with `store` and tells every Guard process that it wrote.
#[cfg(target_os = "macos")]
pub(crate) fn cached_write(
    account: &str,
    value: &str,
    max_bytes: usize,
    load: impl FnMut(usize) -> Result<Option<String>, String>,
    store: impl FnOnce() -> Result<(), String>,
) -> Result<(), String> {
    platform::OPERATION.with(|operation| {
        locked(platform::cache()).write_in(
            operation.borrow_mut().as_mut(),
            account,
            value,
            max_bytes,
            load,
            store,
        )
    })
}

/// Runs a locked read-modify-write operation with its own record of what it
/// read, so its writes are checked against those reads and nothing else. A
/// nested call joins the operation already running on this thread.
#[cfg(target_os = "macos")]
pub(crate) fn within_operation<T>(operation: impl FnOnce() -> T) -> T {
    let started = platform::OPERATION.with(|current| {
        let mut current = current.borrow_mut();
        if current.is_some() {
            return false;
        }
        *current = Some(Seen::new());
        true
    });
    // Only the call that started the operation may end it.
    let _scope = started.then(|| platform::OperationScope);
    operation()
}

#[cfg(test)]
#[path = "approval_enrollment_secret_cache_tests.rs"]
mod tests;
