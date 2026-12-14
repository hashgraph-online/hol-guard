//! Whether the keychains a lookup can reach are unlocked, read without any
//! dialog.
//!
//! `SecKeychainGetStatus` only reports the keychain's state; unlike a read of
//! an item, or `security show-keychain-info`, it never asks SecurityAgent for
//! a password prompt. Callers that must not queue a dialog nobody can answer
//! use it to skip keychain work while a keychain is locked.

use std::ffi::c_void;
use std::ptr::null;

/// `kSecUnlockStateStatus` from `SecKeychain.h`.
const UNLOCK_STATE_STATUS: u32 = 1;

#[link(name = "Security", kind = "framework")]
extern "C" {
    fn SecKeychainCopySearchList(search_list: *mut *const c_void) -> i32;
    fn SecKeychainGetStatus(keychain: *const c_void, status: *mut u32) -> i32;
}

#[link(name = "CoreFoundation", kind = "framework")]
extern "C" {
    fn CFRelease(object: *const c_void);
    fn CFArrayGetCount(array: *const c_void) -> isize;
    fn CFArrayGetValueAtIndex(array: *const c_void, index: isize) -> *const c_void;
}

/// `Some(true)` when every keychain in the user's search list is unlocked,
/// `Some(false)` when any is locked, and `None` when the list or a state
/// could not be read or the list is empty. A lookup that names no keychain,
/// such as `security find-generic-password`, searches this whole list, so a
/// single locked keychain in it can still raise a dialog.
pub fn search_list_unlocked() -> Option<bool> {
    let mut list: *const c_void = null();
    // SAFETY: `list` is a valid out-pointer; on success it receives an owned
    // CFArray of keychain references that is released below.
    let copied = unsafe { SecKeychainCopySearchList(&mut list) };
    if copied != 0 || list.is_null() {
        return None;
    }
    // SAFETY: `list` is the live CFArray copied above.
    let count = unsafe { CFArrayGetCount(list) };
    let mut answer = (count > 0).then_some(true);
    for index in 0..count.max(0) {
        // SAFETY: `index` is within the array's bounds; the value is borrowed
        // from the array, which stays alive until the release below.
        let keychain = unsafe { CFArrayGetValueAtIndex(list, index) };
        let mut status = 0u32;
        let read = if keychain.is_null() {
            -1
        } else {
            // SAFETY: `keychain` is a borrowed keychain reference and
            // `status` is a valid out-pointer.
            unsafe { SecKeychainGetStatus(keychain, &mut status) }
        };
        if read != 0 {
            answer = None;
            break;
        }
        if status & UNLOCK_STATE_STATUS == 0 {
            answer = Some(false);
            break;
        }
    }
    // SAFETY: Releases the one reference `SecKeychainCopySearchList` returned.
    unsafe { CFRelease(list) };
    answer
}

#[cfg(test)]
mod tests {
    use super::search_list_unlocked;

    #[test]
    fn reading_the_lock_state_answers_without_a_prompt() {
        // A build host may have no keychains; either way the call must
        // return rather than block on a dialog.
        let _ = search_list_unlocked();
    }
}
