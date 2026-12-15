#![cfg(unix)]

//! Removing an untracked Go build cache runs in the workspace sandbox, but
//! only when nothing earlier in the command could have put work into it.

use crate::pretool_git_session_ops::session;

const CONTAINED: &str = "native_workspace_containment_required";

const README: &str = "This directory holds cached build artifacts from the Go build system.\n\
Run \"go clean -cache\" if the directory is getting too large.\n\
Run \"go clean -fuzzcache\" to delete the fuzz cache.\n\
See golang.org to learn more about Go.\n";

#[test]
fn an_edit_before_a_cache_removal_keeps_the_review() {
    let session = session("go-cache-removal");
    let cache = session.primary.join(".gocache");
    std::fs::create_dir_all(cache.join("ec")).unwrap();
    std::fs::write(cache.join("README"), README).unwrap();
    std::fs::write(cache.join("trim.txt"), "1765790000").unwrap();
    std::fs::write(cache.join("ec").join(format!("{}-a", "e".repeat(64))), "x").unwrap();
    std::fs::write(session.primary.join("notes.txt"), "draft\n").unwrap();
    let alone = session.evaluate_at("rm -rf .gocache", &session.primary);
    assert_eq!(alone.reason_code, CONTAINED, "rm -rf .gocache");
    // `w` copies the notes into the cache, in any order, before `d` empties them.
    for command in [
        "sed -i -e 'w .gocache/saved' -e d notes.txt && rm -rf .gocache",
        "sed --in-place='.gocache/*' d notes.txt && rm -rf .gocache",
        "rm -rf .gocache | sed -i -e 'w .gocache/saved' -e d notes.txt",
        "rm -rf .gocache; sed -i -e 'w .gocache/saved' -e d notes.txt",
    ] {
        let result = session.evaluate_at(command, &session.primary);
        assert_ne!(result.minimum_action, "allow", "{command}");
        assert_ne!(result.reason_code, CONTAINED, "{command}");
    }
}
