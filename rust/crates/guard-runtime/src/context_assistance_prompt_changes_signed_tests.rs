//! A note on the newest commits runs no program the repository configures.
#![cfg(unix)]
use super::session::ON;
use super::*;

/// Finding where a note on the newest commits starts reads `git log`, which
/// with `log.showSignature` set would run the configured `gpg.program` on a
/// signed commit.
#[test]
fn finding_the_newest_commits_runs_no_signature_program() {
    use std::os::unix::fs::PermissionsExt;
    let repo = Repo::new();
    repo.write("src/core.py", &CORE.replace("return 1", "return 2"));
    repo.commit("teammate: other returns 2");
    // Rewrite HEAD as a commit carrying a signature header.
    let raw = repo.git(&["cat-file", "commit", "HEAD"]);
    let (header, message) = raw.split_once("\n\n").unwrap();
    let signed = format!(
        "{header}\ngpgsig -----BEGIN PGP SIGNATURE-----\n \n AAAA\n -----END PGP SIGNATURE-----\n\n{message}"
    );
    let object = repo.home.path().join("signed-commit");
    fs::write(&object, signed).unwrap();
    let object = object.display().to_string();
    let id = repo.git(&["hash-object", "-t", "commit", "-w", &object]);
    repo.git(&["update-ref", "HEAD", id.trim()]);
    let marker = repo.home.path().join("ran");
    let script = repo.home.path().join("gpg.sh");
    fs::write(
        &script,
        format!("#!/bin/sh\ntouch '{}'\nexit 1\n", marker.display()),
    )
    .unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    repo.git(&["config", "log.showSignature", "true"]);
    repo.git(&["config", "gpg.program", &script.display().to_string()]);
    let guard_home = tempfile::tempdir().unwrap();
    fs::write(guard_home.path().join("config.toml"), ON).unwrap();
    let root = fs::canonicalize(repo.path()).unwrap();
    for prompt in [
        "Teammates pushed several commits and the suite now fails.",
        "A teammate pushed a fix and now the tests fail.",
    ] {
        let session = repo.session(prompt);
        let changed = since_start(
            guard_home.path(),
            repo.home.path(),
            &root,
            "codex",
            Some(&session),
            prompt,
            later(),
        );
        assert!(changed.is_some_and(|changed| changed.text.contains("other returns 2")));
        assert!(
            !marker.exists(),
            "a configured signature program ran: {prompt}"
        );
    }
}
