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
//! one. So a copy is current unless something outside Guard edited the item,
//! and an age limit bounds that case. A read that fails drops the copy and
//! fails closed, as it did before: a missing notice is not proof that nothing
//! changed, so a copy never stands in for an item the keychain will not return.
//!
//! Writes never trust a copy. Callers update these items read-modify-write
//! under their own lock, so before storing, the cache reads the item afresh
//! and refuses the write when it differs from what this process was last
//! served. A lost or late notification can therefore leave a reader on an old
//! value for at most `MAX_COPY_AGE`, but it can never make a write replace
//! newer state, such as consumed claims, with that old value.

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

pub(crate) struct SecretCache<S> {
    signal: S,
    copies: HashMap<(String, usize), Copy>,
    /// The value this process last saw for each item, read or written, so a
    /// write can check it was derived from the item's current value.
    served: HashMap<(String, usize), Option<String>>,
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

    pub(crate) fn read(
        &mut self,
        account: &str,
        max_bytes: usize,
        now: Instant,
        load: impl FnOnce() -> Result<Option<String>, String>,
    ) -> Result<Option<String>, String> {
        let key = (account.to_owned(), max_bytes);
        let result = self.read_copy_or_load(&key, now, load);
        if let Ok(value) = &result {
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

    /// Writes `value` to `account` with `store`. `load` reads the item afresh,
    /// without a copy, at the given size limit.
    pub(crate) fn write(
        &mut self,
        account: &str,
        value: &str,
        max_bytes: usize,
        mut load: impl FnMut(usize) -> Result<Option<String>, String>,
        store: impl FnOnce() -> Result<(), String>,
    ) -> Result<(), String> {
        let seen: Vec<(usize, Option<String>)> = self
            .served
            .iter()
            .filter(|((served_account, _), _)| served_account == account)
            .map(|((_, limit), value)| (*limit, value.clone()))
            .collect();
        let mut limits = vec![max_bytes];
        for (limit, seen_value) in seen {
            let current = match load(limit) {
                Ok(current) => current,
                Err(error) => {
                    self.forget(account);
                    return Err(error);
                }
            };
            if current != seen_value {
                // Another process wrote after this one read, and its notice
                // has not arrived. The caller's new value was built on the old
                // one, so storing it would undo that write.
                self.forget(account);
                return Err(STALE_WRITE.to_owned());
            }
            limits.push(limit);
        }
        let result = store();
        // Success or not, no copy is known to be current any more. The post
        // also reaches this process's own watch, so the next read here loads
        // the item afresh, and so does a read in every other Guard process.
        self.forget(account);
        if result.is_ok() {
            // The next write to this item, even with no read in between, is
            // checked against what this one stored. Reads trim the item.
            let stored = Some(value.trim().to_owned());
            for limit in limits {
                self.served
                    .insert((account.to_owned(), limit), stored.clone());
            }
        }
        self.signal.post();
        result
    }

    /// Drops every copy, and what this process saw of `account`. What it saw
    /// of other items stays, so their next writes are still checked.
    fn forget(&mut self, account: &str) {
        self.copies.clear();
        self.served
            .retain(|(served_account, _), _| served_account != account);
    }
}

#[cfg(target_os = "macos")]
mod platform {
    use super::{ChangeSignal, SecretCache, CHANGE_NOTICE};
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
    locked(platform::cache()).read(account, max_bytes, Instant::now(), load)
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
    locked(platform::cache()).write(account, value, max_bytes, load, store)
}

#[cfg(test)]
#[path = "approval_enrollment_secret_cache_tests.rs"]
mod tests;
