//! `run_command`: what is decided before the daemon is loaded.

use super::tests::{command, prompt, FakeDaemon};
use super::{failure, run_command, Failure};

#[test]
fn sites_allow_is_refused_before_any_daemon_is_loaded() {
    // With Guard stopped, or no Guard home at all, the refusal still points to the card.
    for words in [
        &["--guard-home", "/tmp/g", "sites", "allow", "example.test"][..],
        &["sites", "allow", "example.test"][..],
    ] {
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run_command(
            &command(words),
            |_: &str| -> Result<FakeDaemon, Failure> { panic!("the daemon was loaded") },
            &mut prompt(true, "y"),
            &mut out,
            &mut err,
        );
        assert_eq!(code, 2);
        assert!(out.is_empty());
        assert!(String::from_utf8(err)
            .expect("utf8")
            .starts_with("site_allow_needs_approval_card: "));
    }
    // Every other command still needs the daemon.
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = run_command(
        &command(&["--guard-home", "/tmp/g", "sites", "list"]),
        |_: &str| -> Result<FakeDaemon, Failure> {
            Err(failure(
                "daemon_unavailable",
                "Guard daemon authority is unavailable",
            ))
        },
        &mut prompt(true, "y"),
        &mut out,
        &mut err,
    );
    assert_eq!(code, 2);
    assert!(String::from_utf8(err)
        .expect("utf8")
        .starts_with("daemon_unavailable: "));
}
