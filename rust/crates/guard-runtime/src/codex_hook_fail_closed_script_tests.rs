//! The guard script is part of every installed Codex command, which is
//! recognised only by its exact text.

use sha2::{Digest as _, Sha256};

use super::*;

#[test]
fn the_installed_script_is_unchanged() {
    assert_eq!(SCRIPT.len(), 745);
    assert_eq!(
        hex::encode(Sha256::digest(SCRIPT.as_bytes())),
        "bce13dd6c63465adff76b73e214f044f3a4d22d3867aa52a9402c9f86b461893"
    );
}

#[test]
fn every_guarded_harness_has_its_own_watch_file() {
    let names: std::collections::BTreeSet<_> = WATCH_FILES.iter().map(|(_, file)| file).collect();
    assert_eq!(names.len(), WATCH_FILES.len());
    assert_eq!(WATCH_FILES[0], ("codex", WATCH_FILE));
}
