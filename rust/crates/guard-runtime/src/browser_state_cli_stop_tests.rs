//! `hol-guard browser stop SESSION` and `stop --all` (BPN-T070).

use serde_json::json;

use super::args::{parse, Action};
use super::tests::{command, drive, prompt, FakeDaemon};

#[test]
fn stop_names_one_session_or_all() {
    assert_eq!(command(&["stop", "--all"]).action, Action::Stop(None));
    assert_eq!(
        command(&["stop", "abc"]).action,
        Action::Stop(Some("abc".to_owned()))
    );
    for words in [
        vec!["stop"],
        vec!["stop", "abc", "--all"],
        vec!["status", "--all"],
        vec!["stop", "abc", "--yes"],
    ] {
        let argv: Vec<String> = words.iter().map(|word| (*word).to_owned()).collect();
        assert!(parse(&argv).is_err(), "{words:?}");
    }
}

#[test]
fn stop_runs_at_once_and_reports_the_removed_grants() {
    for (words, body) in [
        (["stop", "abc"], json!({"action": "stop", "session": "abc"})),
        (["stop", "--all"], json!({"action": "stop", "all": true})),
    ] {
        let mut daemon = FakeDaemon::with(vec![json!({
            "state": "stopped", "sessions": 1, "grants_removed": 2, "grants_left": 1,
        })]);
        let mut asked = prompt(false, "");
        let outcome = drive(&words, &mut daemon, &mut asked);
        assert_eq!(outcome.code, 0);
        assert_eq!(asked.asked, 0);
        assert_eq!(
            outcome.out,
            "Stopped 1 browser session(s) and removed 2 session grant(s).\n\
             1 session grant(s) could not be removed. The stopped session cannot use them.\n"
        );
        let expected = (
            "POST".to_owned(),
            "/v1/browser/live/control".to_owned(),
            body,
        );
        assert_eq!(daemon.calls, [expected]);
    }
}

#[test]
fn status_shows_the_id_a_stop_takes() {
    let mut daemon = FakeDaemon::with(vec![
        json!({"sessions": []}),
        json!({"grants": []}),
        json!({"sessions": [{"session": "abc", "harness": "codex", "state": "paused"}]}),
    ]);
    let outcome = drive(&["status"], &mut daemon, &mut prompt(false, ""));
    // This daemon answers nothing about the routes, so the first line says the status is not known.
    let (protection, rest) = outcome.out.split_once('\n').expect("two parts");
    assert!(protection.starts_with("Browser protection: status not known."));
    assert_eq!(rest, "abc  codex  paused\nLive browser grants: 0\n");
}
