//! Saving and loading the browser's sign-in as a file (Browser Protection Next, PRD C11,
//! BPN-T084).
//!
//! A saved file holds the cookies of every site the browser is signed in to, so saving one is a
//! cookie export and loading one signs the browser in as someone. Both carry
//! [`SIGN_IN_STATE_CATEGORY`]. No site, category or server grant covers it, so each one asks, in
//! any browser: Guard cannot tell whether an isolated browser has signed in yet.

use guard_contracts::{BrowserSignInFileUseV1, BrowserVerbV1};

use crate::browser_driver_compile::{CompiledBrowserOperationV1, CompiledBrowserToolV1};

/// The risk category a sign-in file adds. No grant covers it.
pub const SIGN_IN_STATE_CATEGORY: &str = "browser_sign_in_state";

/// Whether a profile operation saves or loads a sign-in file: it reads or writes cookies through
/// a file its profile names.
pub(crate) fn file_use(operation: &CompiledBrowserOperationV1) -> Option<BrowserSignInFileUseV1> {
    if operation.pointers.file.is_empty() {
        return None;
    }
    match operation.verb {
        BrowserVerbV1::CookieRead => Some(BrowserSignInFileUseV1::Save),
        BrowserVerbV1::CookieWrite => Some(BrowserSignInFileUseV1::Load),
        _ => None,
    }
}

/// Whether a first-party driver tool saves or loads a sign-in file.
pub(crate) fn moves_sign_in(server: &str, operation: &str) -> bool {
    match crate::browser_first_party_drivers::first_party_server_tool(server, operation) {
        Some(CompiledBrowserToolV1::Fixed(compiled)) => file_use(compiled).is_some(),
        Some(CompiledBrowserToolV1::Discriminated { cases, .. }) => {
            cases.values().any(|case| file_use(case).is_some())
        }
        _ => false,
    }
}

/// The headline phrase for a sign-in file.
#[must_use]
pub fn sign_in_phrase(direction: BrowserSignInFileUseV1) -> &'static str {
    match direction {
        BrowserSignInFileUseV1::Save => "save the browser's sign-ins to a file",
        BrowserSignInFileUseV1::Load => "load saved sign-ins from a file",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_two_state_file_tools_move_sign_in() {
        assert!(moves_sign_in("playwright", "browser_storage_state"));
        assert!(moves_sign_in("playwright", "browser_set_storage_state"));
        for other in [
            "browser_cookie_list",
            "browser_evaluate",
            "browser_file_upload",
        ] {
            assert!(!moves_sign_in("playwright", other), "{other}");
        }
        assert!(!moves_sign_in("some-other-server", "browser_storage_state"));
    }
}
