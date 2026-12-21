//! `git -c commit.gpgsign=true commit` asks Git to sign one commit, the
//! choice `-S` makes. The local write proof answers both spellings alike, so
//! a Git read after the commit keeps the proof the read has on its own.
#![cfg(unix)]

use crate::pretool_git_session_ops::session;

const WRITE: &str = "native_exact_safe_git_local_write";

#[test]
fn signing_one_commit_by_setting_is_proven_as_dash_s_is() {
    let session = session("signset");
    std::fs::write(session.primary.join("notes.md"), "notes\n").unwrap();
    let allowed = |command: &str| {
        let result = session.evaluate_at(command, &session.primary);
        (result.minimum_action == "allow" && result.reason_code == WRITE)
            .then_some(())
            .ok_or(format!(
                "{command}: {} {}",
                result.minimum_action, result.reason_code
            ))
    };
    // Whether `-S` is proven depends on an installed GnuPG; the setting
    // must answer exactly as `-S` does on this host.
    let explicit = allowed("git add -A && git commit -q -S -m x && git rev-parse HEAD").is_ok();
    for command in [
        "git add -A && git -c commit.gpgsign=true commit -q -m x && git rev-parse HEAD",
        "git add -A && git -c commit.gpgSign=yes commit -q -m x && git log -1 --format=%H",
        concat!(
            "git add notes.md && git -c user.name=a -c user.email=a@example.invalid ",
            "-c commit.gpgsign=true commit -q -m 'docs: notes' && git rev-parse HEAD"
        ),
    ] {
        assert_eq!(allowed(command).is_ok(), explicit, "{command}");
    }
    // Turning signing off for one commit is proven like an unsigned commit.
    allowed("git add -A && git -c commit.gpgsign=false commit -q -m x && git rev-parse HEAD")
        .unwrap();
    // The signing program, not the spelling, decides: a configured program
    // outside the trusted locations keeps the commit under review either way.
    session.config(&["gpg.program", "/tmp/gpg"]);
    for command in [
        "git add -A && git commit -q -S -m x && git rev-parse HEAD",
        "git add -A && git -c commit.gpgsign=true commit -q -m x && git rev-parse HEAD",
        "git -c commit.gpgsign=true commit -q -m x",
    ] {
        assert!(allowed(command).is_err(), "{command}");
    }
    session.config(&["--unset-all", "gpg.program"]);
    // Other settings in front of `commit`, and the setting in front of a merge
    // or rebase, keep the review.
    for command in [
        "git -c gpg.program=/tmp/gpg -c commit.gpgsign=true commit -m x",
        "git -c core.hooksPath=/tmp/hooks -c commit.gpgsign=true commit -m x",
        "git -c commit.gpgsign=true merge main",
        "git -c commit.gpgsign=true rebase main",
    ] {
        assert!(allowed(command).is_err(), "{command}");
    }
}
