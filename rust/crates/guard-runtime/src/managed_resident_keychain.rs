//! The resident never waits on a Keychain dialog.
//!
//! On macOS a Keychain read of a locked login keychain asks SecurityAgent to
//! show an unlock dialog and blocks until someone answers it. The resident
//! reads its approval and workspace-review secure state while it holds the
//! approval-authority transition, so one unanswered dialog kept that
//! transition held for as long as the user was away. Every policy push then
//! timed out on it with `native_approval_authority_busy`, the direct-lane ACK
//! stayed withdrawn, and every hook in every session waited out its deadline.
//!
//! The resident is a background service with nobody to answer a dialog, so it
//! turns Keychain interaction off for its whole process at startup. A locked
//! keychain then fails the read at once with the existing
//! `native_approval_secure_state_unavailable` error, which every caller already
//! treats as fail-closed, and the transition is released. Foreground commands
//! run in their own processes and keep the usual prompts.

/// Turn Keychain user interaction off for the rest of this process. Returns
/// whether interaction is now off.
#[cfg(target_os = "macos")]
pub(super) fn disable_keychain_interaction_for_process() -> bool {
    use security_framework::os::macos::keychain::SecKeychain;

    // The returned guard turns interaction back on when dropped. The resident
    // keeps it off until it exits, so the guard is never dropped.
    match SecKeychain::disable_user_interaction() {
        Ok(interaction_off) => {
            std::mem::forget(interaction_off);
            true
        }
        Err(_) => false,
    }
}

/// Other platforms have no secret-store dialog that can hold a read.
#[cfg(not(target_os = "macos"))]
pub(super) fn disable_keychain_interaction_for_process() -> bool {
    true
}

#[cfg(all(test, target_os = "macos"))]
#[path = "managed_resident_keychain_tests.rs"]
mod tests;
