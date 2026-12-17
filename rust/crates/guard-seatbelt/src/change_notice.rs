//! A cross-process "this changed" signal over Darwin notifications.
//!
//! `notify_post` and `notify_check` go to `notifyd`, never to the keychain
//! service, so a process can learn that another process wrote a keychain item
//! without asking the keychain service anything. A reader that caches an item
//! checks its watch before each use and reloads only after a post.

use std::ffi::{c_char, c_int, CString};
use std::time::{Duration, Instant};

/// `NOTIFY_STATUS_OK` from `<notify.h>`.
const NOTIFY_STATUS_OK: u32 = 0;

extern "C" {
    fn notify_post(name: *const c_char) -> u32;
    fn notify_register_check(name: *const c_char, out_token: *mut c_int) -> u32;
    fn notify_check(token: c_int, check: *mut c_int) -> u32;
    fn notify_cancel(token: c_int) -> u32;
}

/// Tells every watcher of `name` that the state behind it changed. Returns
/// whether the notification was posted.
pub fn post_change(name: &str) -> bool {
    let Ok(name) = CString::new(name) else {
        return false;
    };
    // SAFETY: `name` is a valid NUL-terminated string for the whole call.
    unsafe { notify_post(name.as_ptr()) == NOTIFY_STATUS_OK }
}

/// One process's registration for posts to a notification name.
#[derive(Debug)]
pub struct ChangeWatch {
    token: c_int,
}

impl ChangeWatch {
    /// Registers for posts to `name`, or `None` when `notifyd` refuses.
    pub fn register(name: &str) -> Option<ChangeWatch> {
        let name = CString::new(name).ok()?;
        let mut token: c_int = 0;
        // SAFETY: `name` is a valid NUL-terminated string and `token` a valid
        // out-pointer for the whole call.
        let status = unsafe { notify_register_check(name.as_ptr(), &mut token) };
        // Build the watch only on success: dropping one cancels its token.
        if status == NOTIFY_STATUS_OK {
            Some(ChangeWatch { token })
        } else {
            None
        }
    }

    /// Whether a post arrived since the last call. The first call after
    /// registering answers `true`, and so does any failed check, so a caller
    /// never keeps state it cannot show is current.
    pub fn changed(&self) -> bool {
        let mut check: c_int = 1;
        // SAFETY: `self.token` came from `notify_register_check` and `check`
        // is a valid out-pointer.
        let status = unsafe { notify_check(self.token, &mut check) };
        status != NOTIFY_STATUS_OK || check != 0
    }

    /// Posts `name` and waits up to `limit` for this watch to see a post.
    ///
    /// `notify_post` returns before `notifyd` has published the change. Any
    /// change pending on this watch is consumed first, so the post the wait
    /// then sees was published after the caller's write finished. Once this
    /// watch sees it, every other watch of the name sees it too, so a writer
    /// that returns after this cannot be followed by a reader that missed the
    /// write. Returns whether a post was seen. A caller must already have
    /// dropped anything the consumed change would have made it drop.
    pub fn post_and_wait(&self, name: &str, limit: Duration) -> bool {
        let _ = self.changed();
        if !post_change(name) {
            return false;
        }
        let started = Instant::now();
        loop {
            if self.changed() {
                return true;
            }
            if started.elapsed() >= limit {
                return false;
            }
            std::thread::sleep(Duration::from_micros(200));
        }
    }
}

impl Drop for ChangeWatch {
    fn drop(&mut self) {
        // SAFETY: `self.token` came from `notify_register_check` and is
        // cancelled exactly once, here.
        unsafe {
            notify_cancel(self.token);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::ChangeWatch;
    use std::time::Duration;

    #[test]
    fn a_post_reaches_every_watch_before_the_writer_returns() {
        let name = format!("org.hol.guard.test.change-notice.{}", std::process::id());
        let writer = ChangeWatch::register(&name).expect("register the writer");
        let reader = ChangeWatch::register(&name).expect("register the reader");
        assert!(
            writer.changed() && reader.changed(),
            "the first check reports a change"
        );
        assert!(!reader.changed(), "nothing was posted since");
        assert!(writer.post_and_wait(&name, Duration::from_secs(5)));
        assert!(reader.changed(), "the reader sees the write at once");
        assert!(!reader.changed(), "and only once");
    }

    #[test]
    fn a_pending_change_does_not_end_the_wait_early() {
        let name = format!(
            "org.hol.guard.test.change-notice.pending.{}",
            std::process::id()
        );
        let writer = ChangeWatch::register(&name).expect("register the writer");
        let reader = ChangeWatch::register(&name).expect("register the reader");
        let _ = reader.changed();
        // A fresh registration reports a change before anything is posted.
        assert!(writer.post_and_wait(&name, Duration::from_secs(5)));
        assert!(reader.changed(), "the wait ended only after this post");
        assert!(!writer.changed(), "the writer's own post was consumed");
    }
}
