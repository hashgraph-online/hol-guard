use serde_json::{json, Value};

use super::super::tests::{drive, prompt, FakeDaemon};

fn history() -> Value {
    json!({"kept_days": 30, "sessions": [{
        "session": "s",
        "harness": "codex",
        "browser": "isolated",
        "provider": null,
        "first_unix": 1_899_999_400,
        "last_unix": 1_900_000_000,
        "summary": "Visited 1 site, typed on 1, 0 blocked.",
        "steps": [
            {"step": "open", "site": "https://a.example.com", "times": 2},
            {"step": "type", "site": null, "times": 1},
        ],
    }]})
}

#[test]
fn state_prints_each_session_as_text() {
    let mut daemon = FakeDaemon::with(vec![history()]);
    let shown = drive(&["state"], &mut daemon, &mut prompt(false, ""));
    assert_eq!(shown.code, 0);
    assert_eq!(
        shown.out,
        "2030-03-17 17:36 UTC to 2030-03-17 17:46 UTC  codex  Throwaway browser\n  Visited 1 site, typed on 1, 0 blocked.\n  \
         open  https://a.example.com  2x\n  type  a page with no known site  1x\n"
    );
    assert_eq!(daemon.calls[0].1, "/v1/browser/history");
    let mut empty = FakeDaemon::with(vec![json!({"sessions": []})]);
    let shown = drive(&["state"], &mut empty, &mut prompt(false, ""));
    assert_eq!(shown.out, "Guard has no browser history on this device.\n");
}

#[test]
fn state_says_how_many_older_sessions_it_leaves_out() {
    let mut answer = history();
    answer["older_sessions"] = json!(7);
    answer["sessions"][0]["browser"] = json!("provider");
    answer["sessions"][0]["provider"] = json!("Browserbase");
    let mut daemon = FakeDaemon::with(vec![answer]);
    let shown = drive(&["state"], &mut daemon, &mut prompt(false, ""));
    assert!(
        shown.out.contains("codex  Browser at Browserbase"),
        "{}",
        shown.out
    );
    assert!(shown
        .out
        .ends_with("7 older session(s) are kept but not listed.\n"));
}

#[test]
fn state_forget_asks_first() {
    let mut daemon = FakeDaemon::default();
    let kept = drive(&["state", "--forget"], &mut daemon, &mut prompt(true, "n"));
    assert_eq!(kept.code, 2);
    assert!(daemon.calls.is_empty());
    let mut daemon = FakeDaemon::with(vec![json!({"sessions_forgotten": 3})]);
    let words = ["state", "--forget", "--yes"];
    let gone = drive(&words, &mut daemon, &mut prompt(false, ""));
    assert_eq!(gone.out, "Removed the history of 3 browser session(s).\n");
    assert_eq!(daemon.calls[0].1, "/v1/browser/history/forget");
}

#[test]
fn forget_device_shows_what_goes_and_presents_the_proof() {
    let mut daemon = FakeDaemon::with(vec![
        json!({"grants": 2, "sessions": 4, "challenge": "proof-1"}),
        json!({"grants_removed": 2, "grants_left": 0, "sessions_forgotten": 4,
               "providers_forgotten": 1, "forgotten": true}),
    ]);
    let done = drive(&["forget-device"], &mut daemon, &mut prompt(true, "y"));
    assert_eq!(done.code, 0);
    for line in [
        "2 live browser grant(s)",
        "4 browser session(s)",
        "Site blocks stay.",
    ] {
        assert!(done.out.contains(line), "{line}: {}", done.out);
    }
    assert!(done.out.ends_with("Forgot 1 connected provider(s).\n"));
    assert_eq!(daemon.calls[1].1, "/v1/browser/forget-device");
    assert_eq!(daemon.calls[1].2, json!({"proof": "proof-1"}));
}

#[test]
fn a_partial_forget_asks_to_run_it_again() {
    let mut daemon = FakeDaemon::with(vec![
        json!({"grants": 1, "sessions": 0, "challenge": "proof-1"}),
        json!({"grants_removed": 0, "grants_left": 1, "sessions_forgotten": 0,
               "providers_forgotten": null, "forgotten": false}),
    ]);
    let words = ["forget-device", "--yes"];
    let done = drive(&words, &mut daemon, &mut prompt(false, ""));
    assert_eq!(done.out.matches("Run the command again.").count(), 2);
    assert_ne!(done.code, 0);
}

#[test]
fn a_partial_forget_answers_one_json_object() {
    let mut daemon = FakeDaemon::with(vec![
        json!({"grants": 1, "sessions": 0, "challenge": "proof-1"}),
        json!({"grants_removed": 0, "grants_left": 1, "sessions_forgotten": 0,
               "providers_forgotten": null, "forgotten": false}),
    ]);
    let words = ["forget-device", "--yes", "--json"];
    let done = drive(&words, &mut daemon, &mut prompt(false, ""));
    let told: Value = serde_json::from_str(&done.out).expect("one object");
    assert_eq!(told["ok"], false);
    assert_eq!(told["grants_left"], 1);
    assert_eq!(told["error"]["code"], "browser_device_partly_forgotten");
    assert_ne!(done.code, 0);
}

#[test]
fn an_unused_grant_is_named_in_the_list() {
    let grants = json!({"grants": [
        {"decision_id": 1, "target": "always", "harness": "codex", "unused_days": 41, "unused": true},
        {"decision_id": 2, "target": "always", "harness": "codex", "unused_days": 3, "unused": false},
    ]});
    let mut daemon = FakeDaemon::with(vec![grants]);
    let shown = drive(&["grants", "list"], &mut daemon, &mut prompt(false, ""));
    let lines: Vec<&str> = shown.out.lines().collect();
    assert!(lines[0].ends_with("until removed  not used for 41 days"));
    assert!(lines[1].ends_with("until removed"));
}
