//! Whether the default (login) keychain is unlocked, read without any dialog.
//!
//! `SecKeychainGetStatus` only reports the keychain's state; unlike a read of
//! an item, or `security show-keychain-info`, it never asks SecurityAgent for
//! a password prompt. Callers that must not queue a dialog nobody can answer
//! use it to skip keychain work while the keychain is locked.

use std::ffi::c_void;
use std::ptr::null_mut;

/// `kSecUnlockStateStatus` from `SecKeychain.h`.
const UNLOCK_STATE_STATUS: u32 = 1;

#[link(name = "Security", kind = "framework")]
extern "C" {
    fn SecKeychainCopyDefault(keychain: *mut *mut c_void) -> i32;
    fn SecKeychainGetStatus(keychain: *mut c_void, status: *mut u32) -> i32;
}

#[link(name = "CoreFoundation", kind = "framework")]
extern "C" {
    fn CFRelease(object: *const c_void);
}

/// `Some(true)` when the default keychain is unlocked, `Some(false)` when it
/// is locked, and `None` when there is no default keychain or its state could
/// not be read.
pub fn default_keychain_unlocked() -> Option<bool> {
    let mut keychain: *mut c_void = null_mut();
    // SAFETY: `keychain` is a valid out-pointer; on success it receives an
    // owned reference that is released below.
    let copied = unsafe { SecKeychainCopyDefault(&mut keychain) };
    if copied != 0 || keychain.is_null() {
        return None;
    }
    let mut status = 0u32;
    // SAFETY: `keychain` is the live reference copied above and `status` is a
    // valid out-pointer.
    let read = unsafe { SecKeychainGetStatus(keychain, &mut status) };
    // SAFETY: Releases the one reference `SecKeychainCopyDefault` returned.
    unsafe { CFRelease(keychain) };
    (read == 0).then_some(status & UNLOCK_STATE_STATUS != 0)
}

#[cfg(test)]
mod tests {
    use super::default_keychain_unlocked;

    #[test]
    fn reading_the_lock_state_answers_without_a_prompt() {
        // A build host may have no default keychain; either way the call must
        // return rather than block on a dialog.
        let _ = default_keychain_unlocked();
    }
}
