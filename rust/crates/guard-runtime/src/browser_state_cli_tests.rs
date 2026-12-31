use std::collections::VecDeque;

use serde_json::{json, Map, Value};

use super::args::{parse, Action, Command, Parsed};
use super::{daemon_answer, execute, Daemon, Failure, Prompt, Reply};

#[derive(Default)]
pub(super) struct FakeDaemon {
    replies: VecDeque<Reply>,
    pub(super) calls: Vec<(String, String, Value)>,
}

impl FakeDaemon {
    pub(super) fn with(replies: Vec<Value>) -> Self {
        let replies = replies
            .into_iter()
            .map(|reply| Ok(reply.as_object().cloned().unwrap_or_default()))
            .collect();
        Self {
            replies,
            calls: Vec::new(),
        }
    }

    fn next(&mut self, method: &str, path: &str, body: Value) -> Reply {
        self.calls.push((method.to_owned(), path.to_owned(), body));
        self.replies.pop_front().unwrap_or_else(|| Ok(Map::new()))
    }
}

impl Daemon for FakeDaemon {
    fn get(&mut self, path: &str) -> Reply {
        self.next("GET", path, Value::Null)
    }

    fn post(&mut self, path: &str, body: Value) -> Reply {
        self.next("POST", path, body)
    }
}

pub(super) struct FakePrompt {
    interactive: bool,
    answer: &'static str,
    pub(super) asked: usize,
}

impl Prompt for FakePrompt {
    fn interactive(&self) -> bool {
        self.interactive
    }

    fn answer(&mut self) -> String {
        self.asked += 1;
        self.answer.to_owned()
    }
}

pub(super) fn prompt(interactive: bool, answer: &'static str) -> FakePrompt {
    FakePrompt {
        interactive,
        answer,
        asked: 0,
    }
}

fn argv(words: &[&str]) -> Vec<String> {
    words.iter().map(|word| (*word).to_owned()).collect()
}

pub(super) fn command(words: &[&str]) -> Command {
    match parse(&argv(words)) {
        Ok(Parsed::Run(command)) => command,
        other => panic!("not a command: {other:?}"),
    }
}

pub(super) struct Outcome {
    pub(super) code: i32,
    pub(super) out: String,
    err: String,
}

pub(super) fn drive(words: &[&str], daemon: &mut FakeDaemon, prompt: &mut FakePrompt) -> Outcome {
    let command = command(words);
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = execute(&command, daemon, prompt, &mut out, &mut err);
    Outcome {
        code,
        out: String::from_utf8(out).expect("utf-8 out"),
        err: String::from_utf8(err).expect("utf-8 err"),
    }
}

fn block_preview() -> Value {
    json!({
        "site": "https://shop.example.test",
        "target": "deny-site",
        "already_blocked": false,
        "challenge": "proof-1",
    })
}

#[test]
fn parse_reads_flags_anywhere_and_each_subcommand() {
    let parsed = command(&[
        "--guard-home",
        "/tmp/g",
        "sites",
        "block",
        "x.test",
        "--yes",
        "--json",
    ]);
    assert_eq!(parsed.guard_home.as_deref(), Some("/tmp/g"));
    assert!(parsed.json && parsed.yes);
    assert_eq!(parsed.action, Action::SitesBlock("x.test".to_owned()));
    assert_eq!(command(&["status"]).action, Action::Status);
    assert_eq!(
        command(&["grants", "revoke", "7"]).action,
        Action::GrantsRevoke(7)
    );
    assert_eq!(
        command(&["--guard-home=/h", "grants", "list"])
            .guard_home
            .as_deref(),
        Some("/h")
    );
    assert!(matches!(
        parse(&argv(&["status", "--help"])),
        Ok(Parsed::Help(_))
    ));
}

#[test]
fn parse_refuses_what_argparse_refused() {
    let refused = |words: &[&str]| parse(&argv(words)).expect_err("refused");
    assert_eq!(
        refused(&["status", "--yes"]),
        "unrecognized arguments: --yes"
    );
    assert_eq!(
        refused(&["status", "--fast"]),
        "unrecognized arguments: --fast"
    );
    assert_eq!(
        refused(&["grants", "revoke", "seven"]),
        "argument decision_id: invalid int value: 'seven'"
    );
    assert_eq!(
        refused(&["sites", "block"]),
        "the following arguments are required: site"
    );
    assert_eq!(
        refused(&[]),
        "the following arguments are required: {status,asks,sites,grants,stop,state,forget-device,weekly-note}"
    );
    assert_eq!(
        refused(&["--guard-home"]),
        "argument --guard-home: expected one argument"
    );
}

#[test]
fn status_joins_sessions_and_grant_count() {
    let mut daemon = FakeDaemon::with(vec![
        json!({"sessions": [
            {"harness": "codex", "profile_mode": "isolated", "current_origin": "https://a.example.test"},
            {"harness": "omp", "profile_mode": "attached", "shared_profile": true},
        ]}),
        json!({"grants": [{"decision_id": 3}]}),
    ]);
    let outcome = drive(&["status"], &mut daemon, &mut prompt(false, ""));
    assert_eq!(outcome.code, 0);
    assert!(outcome.out.ends_with(
        "codex  isolated  https://a.example.test\n\
         omp  attached  shared profile  no page yet\n\
         Live browser grants: 1\n"
    ));
    let paths: Vec<&str> = daemon.calls.iter().map(|call| call.1.as_str()).collect();
    assert_eq!(
        paths,
        [
            "/v1/browser/sessions",
            "/v1/browser/grants",
            "/v1/browser/live",
            "/v1/browser/routes"
        ]
    );
}

#[test]
fn lists_render_each_row_and_empty_answers() {
    let grant = json!({"grants": [{
        "decision_id": 4, "target": "allow-action", "category": "checkout",
        "site": "https://shop.example.test", "harness": "codex", "remaining_seconds": 3725,
    }]});
    let mut daemon = FakeDaemon::with(vec![grant]);
    let outcome = drive(&["grants", "list"], &mut daemon, &mut prompt(false, ""));
    assert_eq!(
        outcome.out,
        "#4  allow-action checkout  https://shop.example.test  codex  1h 2m left\n"
    );
    let site = json!({"sites": [{
        "decision_id": 9, "decision": "deny", "target": "deny-site-group",
        "site_group": "example.test", "expires_at": "2026-12-01T00:00:00Z",
    }]});
    let mut daemon = FakeDaemon::with(vec![site]);
    let outcome = drive(&["sites", "list"], &mut daemon, &mut prompt(false, ""));
    assert_eq!(
        outcome.out,
        "#9  deny  deny-site-group  example.test  until 2026-12-01T00:00:00Z\n"
    );
    let mut daemon = FakeDaemon::with(vec![json!({"sites": []})]);
    let outcome = drive(&["sites", "list"], &mut daemon, &mut prompt(false, ""));
    assert_eq!(outcome.out, "Guard remembers no browser sites.\n");
}

#[test]
fn block_previews_asks_then_presents_the_proof() {
    let done = json!({"site": "https://shop.example.test", "already_blocked": false});
    let mut daemon = FakeDaemon::with(vec![block_preview(), done]);
    let mut person = prompt(true, "y\n");
    let outcome = drive(
        &["sites", "block", " https://shop.example.test "],
        &mut daemon,
        &mut person,
    );
    assert_eq!(outcome.code, 0);
    assert_eq!(person.asked, 1);
    assert_eq!(
        outcome.out,
        "Blocking https://shop.example.test (this origin) for every agent until you forget it.\n\
         Block this site? [y/N] \
         Blocked https://shop.example.test for every agent until you forget it.\n"
    );
    assert_eq!(daemon.calls[0].1, "/v1/browser/sites/block/preview");
    assert_eq!(
        daemon.calls[0].2,
        json!({"site": "https://shop.example.test"})
    );
    assert_eq!(daemon.calls[1].1, "/v1/browser/sites/block");
    assert_eq!(
        daemon.calls[1].2,
        json!({"site": "https://shop.example.test", "proof": "proof-1"})
    );
}

#[test]
fn json_keeps_preview_off_standard_output() {
    let done = json!({"site": "https://shop.example.test", "already_blocked": false});
    let mut daemon = FakeDaemon::with(vec![block_preview(), done.clone()]);
    let words = [
        "sites",
        "block",
        "https://shop.example.test",
        "--yes",
        "--json",
    ];
    let outcome = drive(&words, &mut daemon, &mut prompt(false, ""));
    assert_eq!(outcome.code, 0);
    assert!(outcome
        .err
        .starts_with("Blocking https://shop.example.test"));
    let answer: Value = serde_json::from_str(outcome.out.trim()).expect("json answer");
    assert_eq!(answer, done);
}

#[test]
fn already_blocked_and_nothing_remembered_change_nothing() {
    let preview = json!({"site": "https://shop.example.test", "already_blocked": true});
    let mut daemon = FakeDaemon::with(vec![preview]);
    let mut person = prompt(true, "y");
    let outcome = drive(
        &["sites", "block", "https://shop.example.test"],
        &mut daemon,
        &mut person,
    );
    assert_eq!(
        outcome.out,
        "https://shop.example.test is already blocked for every agent. Nothing changed.\n"
    );
    assert_eq!((daemon.calls.len(), person.asked), (1, 0));
    let preview = json!({"site": "example.test", "nothing_remembered": true});
    let mut daemon = FakeDaemon::with(vec![preview]);
    let outcome = drive(
        &["sites", "forget", "example.test"],
        &mut daemon,
        &mut person,
    );
    assert_eq!(
        outcome.out,
        "Guard remembers nothing for example.test. Nothing changed.\n"
    );
    assert_eq!(daemon.calls.len(), 1);
}

#[test]
fn forget_lists_the_rows_it_removes() {
    let preview = json!({
        "site": "example.test",
        "challenge": "proof-2",
        "rows": [{"decision_id": 2, "decision": "allow", "target": "allow-action",
                  "verb": "submit", "site": "https://a.example.test"}],
    });
    let done = json!({"site": "example.test", "forgotten": 1});
    let mut daemon = FakeDaemon::with(vec![preview, done]);
    let outcome = drive(
        &["sites", "forget", "example.test", "--yes"],
        &mut daemon,
        &mut prompt(false, ""),
    );
    assert_eq!(
        outcome.out,
        "Forgetting example.test removes:\n  \
         #2  allow  allow-action submit  https://a.example.test\n\
         Forgot 1 remembered row(s) for example.test.\n"
    );
}

#[test]
fn revoke_shows_the_grant_and_sends_the_proof() {
    let preview = json!({
        "grant": {"decision_id": 5, "target": "allow-action", "harness": "omp"},
        "challenge": "proof-3",
    });
    let done = json!({"decision_id": 5, "revoked": true});
    let mut daemon = FakeDaemon::with(vec![preview, done]);
    let outcome = drive(
        &["grants", "revoke", "5", "--yes"],
        &mut daemon,
        &mut prompt(false, ""),
    );
    assert_eq!(
        outcome.out,
        "Revoking #5  allow-action  a site no live session is on  omp  until removed\n\
         Revoked grant #5.\n"
    );
    assert_eq!(
        daemon.calls[1].2,
        json!({"decision_id": 5, "proof": "proof-3"})
    );
}

#[test]
fn a_change_without_a_terminal_or_a_yes_is_refused() {
    let mut daemon = FakeDaemon::with(vec![block_preview()]);
    let words = ["sites", "block", "https://shop.example.test", "--json"];
    let outcome = drive(&words, &mut daemon, &mut prompt(false, ""));
    assert_eq!(outcome.code, 2);
    let answer: Value = serde_json::from_str(outcome.out.trim()).expect("json error");
    assert_eq!(
        answer,
        json!({"ok": false, "error": {
            "code": "confirmation_required",
            "message": "Pass --yes to apply without a terminal prompt.",
        }})
    );
    assert_eq!(daemon.calls.len(), 1);
}

#[test]
fn anything_but_yes_cancels() {
    let mut daemon = FakeDaemon::with(vec![block_preview()]);
    let outcome = drive(
        &["sites", "block", "https://shop.example.test"],
        &mut daemon,
        &mut prompt(true, "n\n"),
    );
    assert_eq!(outcome.code, 2);
    assert_eq!(outcome.err, "cancelled: Nothing was changed.\n");
    assert_eq!(daemon.calls.len(), 1);
}

#[test]
fn a_missing_challenge_or_empty_site_is_refused() {
    let preview = json!({"site": "https://shop.example.test", "already_blocked": false});
    let mut daemon = FakeDaemon::with(vec![preview]);
    let outcome = drive(
        &["sites", "block", "https://shop.example.test", "--yes"],
        &mut daemon,
        &mut prompt(false, ""),
    );
    assert_eq!(
        outcome.err,
        "daemon_schema_invalid: The daemon did not return a proof challenge.\n"
    );
    assert_eq!(daemon.calls.len(), 1);
    let mut daemon = FakeDaemon::default();
    let outcome = drive(
        &["sites", "forget", "  "],
        &mut daemon,
        &mut prompt(false, ""),
    );
    assert_eq!(
        outcome.err,
        "invalid_request: Name a site, for example https://shop.example.test.\n"
    );
    assert!(daemon.calls.is_empty());
}

#[test]
fn sites_allow_files_nothing_and_points_to_the_card() {
    assert_eq!(
        command(&["sites", "allow", "https://shop.example.test"]).action,
        Action::SitesAllow("https://shop.example.test".to_owned())
    );
    assert!(parse(&argv(&["sites", "allow", "example.test", "--yes"])).is_err());
    assert_eq!(
        parse(&argv(&["sites", "allow"])),
        Err("the following arguments are required: site".to_owned())
    );
    let mut daemon = FakeDaemon::default();
    let mut asked = prompt(true, "y");
    let outcome = drive(
        &["sites", "allow", "https://shop.example.test"],
        &mut daemon,
        &mut asked,
    );
    assert_eq!(outcome.code, 2);
    assert!(outcome.out.is_empty());
    assert!(outcome.err.starts_with(
        "site_allow_needs_approval_card: Guard allows a site only from its approval card"
    ));
    // No preview, no proof and no question: nothing reaches the daemon.
    assert!(daemon.calls.is_empty());
    assert_eq!(asked.asked, 0);
    let outcome = drive(
        &["--json", "sites", "allow", "example.test"],
        &mut daemon,
        &mut prompt(false, ""),
    );
    let answer: Value = serde_json::from_str(outcome.out.trim()).expect("json");
    assert_eq!(answer["ok"], json!(false));
    assert_eq!(
        answer["error"]["code"],
        json!("site_allow_needs_approval_card")
    );
    assert!(daemon.calls.is_empty());
    let outcome = drive(
        &["sites", "allow", " "],
        &mut daemon,
        &mut prompt(false, ""),
    );
    assert_eq!(
        outcome.err,
        "invalid_request: Name a site, for example https://shop.example.test.\n"
    );
}

#[test]
fn daemon_failures_keep_their_code() {
    let ok = daemon_answer(&json!({"ok": {"grants": []}})).expect("row");
    assert_eq!(ok.get("grants"), Some(&json!([])));
    let refused =
        json!({"error": "http", "message": "m", "status": 404, "code": "grant_not_found"});
    assert_eq!(daemon_answer(&refused).unwrap_err().code, "grant_not_found");
    let http = json!({"error": "http", "message": "m", "status": 500, "code": null});
    assert_eq!(
        daemon_answer(&http).unwrap_err().code,
        "daemon_request_failed"
    );
    let down = json!({"error": "transport", "message": "m", "status": null});
    let refusal: Failure = daemon_answer(&down).unwrap_err();
    assert_eq!(refusal.code, "daemon_unavailable");
}

struct BrokenPipe;

impl std::io::Write for BrokenPipe {
    fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
        Err(std::io::ErrorKind::BrokenPipe.into())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn an_answer_that_cannot_be_written_is_not_a_success() {
    let mut daemon = FakeDaemon::with(vec![json!({"grants": []})]);
    let command = command(&["grants", "list"]);
    let mut err = Vec::new();
    let code = execute(
        &command,
        &mut daemon,
        &mut prompt(false, ""),
        &mut BrokenPipe,
        &mut err,
    );
    assert_eq!(code, 2);
    assert_eq!(
        String::from_utf8(err).expect("utf-8 err"),
        "output_failed: Guard could not write the answer.\n"
    );
}
