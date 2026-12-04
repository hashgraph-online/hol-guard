//! Keychain reads never open a dialog that nobody is there to answer.
//!
//! On macOS a read of a locked login keychain, or of an item whose access list
//! does not name the calling binary, asks SecurityAgent to show a dialog and
//! holds one securityd thread until someone answers it. Guard's background
//! processes (the daemon, residents, hooks, relays and test runtimes) read
//! secure state many times a minute. With a locked keychain every read left
//! another dialog queued, and once securityd reached its thread limit every
//! keychain client on the Mac stalled, Guard included.
//!
//! Before its first keychain call a process therefore decides once whether a
//! person can answer a dialog: only when both standard input and standard error
//! are a terminal. Every other process turns keychain interaction off, so a
//! read that would need a dialog fails at once and the caller fails closed.
//! Nothing is allowed that was not allowed before; a command a person runs in a
//! terminal still gets the usual prompt.
//!
//! Every keychain call in Guard goes through `settle_keychain_interaction`
//! first: the approval secure-state store and the managed proxy credential
//! read share this one per-process decision.

/// How the host binary reads whether every keychain in the search list is
/// unlocked, without a dialog: `Some(true)`, `Some(false)`, or `None` when it
/// cannot tell. The FFI lives in a runtime-only crate this crate must not
/// depend on, so the runtime registers it at launch.
pub type SearchListUnlockedProbe = fn() -> Option<bool>;

static SEARCH_LIST_UNLOCKED_PROBE: std::sync::OnceLock<SearchListUnlockedProbe> =
    std::sync::OnceLock::new();

/// Register the lock-state probe once per process. Later calls are ignored.
pub fn register_search_list_unlocked_probe(probe: SearchListUnlockedProbe) {
    let _ = SEARCH_LIST_UNLOCKED_PROBE.set(probe);
}

/// The registered probe's answer, or `None` when no probe is registered, so
/// a caller that needs a known-unlocked keychain fails closed.
pub fn search_list_unlocked() -> Option<bool> {
    SEARCH_LIST_UNLOCKED_PROBE.get().and_then(|probe| probe())
}

/// Whether this process may let the keychain show a dialog.
#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
pub fn keychain_dialogs_allowed(stdin_is_terminal: bool, stderr_is_terminal: bool) -> bool {
    stdin_is_terminal && stderr_is_terminal
}

/// Turn keychain interaction off for the rest of this process unless a person
/// can answer a dialog, and report whether the keychain may be used at all.
/// Decided once per process. A background process whose interaction could not
/// be turned off must not reach the keychain, so it gets `false` and fails
/// closed rather than risk a dialog.
#[cfg(target_os = "macos")]
pub fn settle_keychain_interaction() -> bool {
    use std::io::IsTerminal;
    static KEYCHAIN_USABLE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *KEYCHAIN_USABLE.get_or_init(|| {
        if keychain_dialogs_allowed(
            std::io::stdin().is_terminal(),
            std::io::stderr().is_terminal(),
        ) {
            return true;
        }
        match security_framework::os::macos::keychain::SecKeychain::disable_user_interaction() {
            Ok(interaction_off) => {
                // The guard turns interaction back on when dropped; keep it
                // off until the process exits.
                std::mem::forget(interaction_off);
                true
            }
            Err(_) => false,
        }
    })
}

#[cfg(test)]
mod tests {
    use super::keychain_dialogs_allowed;

    #[test]
    fn only_a_terminal_session_may_show_a_keychain_dialog() {
        assert!(keychain_dialogs_allowed(true, true));
        assert!(!keychain_dialogs_allowed(false, true));
        assert!(!keychain_dialogs_allowed(false, false));
        assert!(!keychain_dialogs_allowed(true, false));
    }
}
