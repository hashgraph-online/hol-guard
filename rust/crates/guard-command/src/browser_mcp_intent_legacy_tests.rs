//! The legacy rollback switch (`HOL_GUARD_BROWSER_PROTECTION=legacy`) classifies browser calls on
//! the pattern tables alone, as before driver profiles.

use super::classify_operation_in;
use crate::browser_provider_switches::BrowserProtectionMode::{Current, Legacy};
use guard_contracts::BrowserIntentV1::{Inspect, Interact, Navigation, Privileged};

#[test]
fn the_legacy_path_skips_the_driver_profile_tables() {
    // Profiled verbs the pattern tables never named fall back to the tables' answer.
    assert_eq!(
        classify_operation_in(Current, "browser_cookie_get", "playwright"),
        Some(Privileged)
    );
    assert_eq!(
        classify_operation_in(Legacy, "browser_cookie_get", "playwright"),
        None
    );
    // Emulation is an interaction (PRD B1).
    assert_eq!(
        classify_operation_in(Current, "browser_network_state_set", "playwright"),
        Some(Interact)
    );
    assert_eq!(
        classify_operation_in(Legacy, "browser_network_state_set", "playwright"),
        Some(Inspect)
    );
}

#[test]
fn both_paths_agree_where_the_tables_already_matched() {
    for mode in [Current, Legacy] {
        assert_eq!(
            classify_operation_in(mode, "browser_navigate", "playwright"),
            Some(Navigation)
        );
        assert_eq!(classify_operation_in(mode, "unrelated_tool", "notes"), None);
    }
}
