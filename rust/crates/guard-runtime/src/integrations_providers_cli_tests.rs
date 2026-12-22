use std::collections::VecDeque;

use serde_json::{json, Map, Value};

use super::args::{parse, Action, Command, Parsed, SettingsChange, DEFAULT_CAPABILITY};
use super::{
    execute, failure, render, Daemon, Failure, Prompt, Reply, PROVIDER_CALL_TIMEOUT_MS,
    READ_TIMEOUT_MS,
};

const PROVIDER: &str = "provider.exampleshield";
const BASE: &str = "/v1/integrations/providers/provider.exampleshield";

#[derive(Default)]
struct FakeDaemon {
    replies: VecDeque<Reply>,
    calls: Vec<(String, String, Value, u64)>,
}

impl FakeDaemon {
    fn with(replies: Vec<Value>) -> Self {
        let replies = replies
            .into_iter()
            .map(|reply| Ok(reply.as_object().cloned().unwrap_or_default()))
            .collect();
        Self {
            replies,
            calls: Vec::new(),
        }
    }

    fn next(&mut self, method: &str, path: &str, body: Value, timeout_ms: u64) -> Reply {
        self.calls
            .push((method.to_owned(), path.to_owned(), body, timeout_ms));
        self.replies.pop_front().unwrap_or_else(|| Ok(Map::new()))
    }

    fn paths(&self) -> Vec<&str> {
        self.calls.iter().map(|call| call.1.as_str()).collect()
    }
}

impl Daemon for FakeDaemon {
    fn get(&mut self, path: &str) -> Reply {
        self.next("GET", path, Value::Null, READ_TIMEOUT_MS)
    }

    fn post(&mut self, path: &str, body: Value, timeout_ms: u64) -> Reply {
        self.next("POST", path, body, timeout_ms)
    }
}

struct FakePrompt {
    interactive: bool,
    lines: VecDeque<&'static str>,
    hidden: Result<&'static str, ()>,
    hidden_reads: usize,
}

impl Prompt for FakePrompt {
    fn interactive(&self) -> bool {
        self.interactive
    }

    fn line(&mut self) -> String {
        self.lines.pop_front().unwrap_or("").to_owned()
    }

    fn hidden_line(&mut self) -> Result<String, Failure> {
        self.hidden_reads += 1;
        self.hidden
            .map(str::to_owned)
            .map_err(|()| failure("terminal_required", "cannot hide"))
    }
}

fn piped(lines: &[&'static str]) -> FakePrompt {
    FakePrompt {
        interactive: false,
        lines: lines.iter().copied().collect(),
        hidden: Err(()),
        hidden_reads: 0,
    }
}

fn terminal(hidden: &'static str, lines: &[&'static str]) -> FakePrompt {
    FakePrompt {
        interactive: true,
        lines: lines.iter().copied().collect(),
        hidden: Ok(hidden),
        hidden_reads: 0,
    }
}

fn argv(words: &[&str]) -> Vec<String> {
    words.iter().map(|word| (*word).to_owned()).collect()
}

fn command(words: &[&str]) -> Command {
    match parse(&argv(words)) {
        Ok(Parsed::Run(command)) => command,
        other => panic!("not a command: {other:?}"),
    }
}

struct Outcome {
    code: i32,
    out: String,
    err: String,
}

impl Outcome {
    fn error_code(&self) -> String {
        let answer: Value = serde_json::from_str(self.out.trim()).expect("json refusal");
        answer["error"]["code"]
            .as_str()
            .unwrap_or_default()
            .to_owned()
    }
}

fn drive(words: &[&str], daemon: &mut FakeDaemon, prompt: &mut FakePrompt) -> Outcome {
    let command = command(words);
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = execute(&command, daemon, prompt, &mut out, &mut err);
    Outcome {
        code,
        out: String::from_utf8(out).expect("utf-8"),
        err: String::from_utf8(err).expect("utf-8"),
    }
}

fn connect_preview() -> Value {
    json!({
        "provider_id": PROVIDER,
        "shares": ["origin"],
        "opt_in_facts": ["page_title"],
        "hosts": ["api.exampleshield.test"],
        "challenge": "proof-1",
    })
}

#[test]
fn options_go_anywhere_and_take_inline_values() {
    let parsed = command(&[
        "connect",
        "--share=page_title",
        PROVIDER,
        "--key-stdin",
        "--guard-home",
        "/synthetic/home",
        "--yes",
    ]);
    assert_eq!(parsed.guard_home.as_deref(), Some("/synthetic/home"));
    assert!(parsed.yes);
    let first = command(&["--guard-home", "/synthetic/home", "--json", "list"]);
    assert!(first.json && first.guard_home.is_some());
    assert_eq!(
        parsed.action,
        Action::Connect {
            provider: PROVIDER.to_owned(),
            key_stdin: true,
            shares: vec!["page_title".to_owned()],
        }
    );
    let test = command(&["test", PROVIDER, "--origin", "https://shop.example.test"]);
    assert_eq!(
        test.action,
        Action::Test {
            provider: PROVIDER.to_owned(),
            origin: "https://shop.example.test".to_owned(),
            capability: DEFAULT_CAPABILITY.to_owned(),
        }
    );
}

#[test]
fn settings_keep_the_shared_facts_unless_asked() {
    let kept = command(&["settings", PROVIDER, "--effect", "browser.x", "observe"]);
    let Action::Settings { change, .. } = kept.action else {
        panic!("not settings");
    };
    assert_eq!(change.shares, None);
    assert_eq!(
        change.effects,
        vec![("browser.x".to_owned(), "observe".to_owned())]
    );
    let set = command(&["settings", PROVIDER, "--share", "a", "--share", "b"]);
    let Action::Settings { change, .. } = set.action else {
        panic!("not settings");
    };
    assert_eq!(change.shares, Some(vec!["a".to_owned(), "b".to_owned()]));
}

#[test]
fn a_bad_command_line_is_refused_before_any_request() {
    for words in [
        vec!["status"],
        vec!["list", "extra"],
        vec!["status", PROVIDER, "--yes"],
        vec!["test", PROVIDER],
        vec!["settings", PROVIDER, "--enforce-blocks", "maybe"],
        vec!["settings", PROVIDER, "--effect", "browser.x"],
        vec!["connect", PROVIDER, "--origin", "https://shop.example.test"],
        vec!["remove", PROVIDER],
        vec![],
    ] {
        assert!(parse(&argv(&words)).is_err(), "{words:?} parsed");
    }
    assert!(matches!(
        parse(&argv(&["settings", "--help"])),
        Ok(Parsed::Help(_))
    ));
}

#[test]
fn a_malformed_provider_id_never_reaches_the_daemon() {
    let mut daemon = FakeDaemon::default();
    let words = ["status", "../provider.exampleshield", "--json"];
    let outcome = drive(&words, &mut daemon, &mut piped(&[]));
    assert_eq!(outcome.code, 2);
    assert_eq!(outcome.error_code(), "not_found");
    assert!(daemon.calls.is_empty());
}

#[test]
fn list_prints_each_provider_and_json_is_the_daemon_answer() {
    let listing = json!({"providers": [{
        "id": PROVIDER, "state": "connected", "verified": true,
        "capabilities": ["browser.origin-reputation"], "name": "Example Shield",
        "summary": "Origin reputation",
    }]});
    let mut daemon = FakeDaemon::with(vec![listing.clone()]);
    let outcome = drive(&["list"], &mut daemon, &mut piped(&[]));
    assert_eq!(outcome.code, 0);
    assert_eq!(
        outcome.out,
        "provider.exampleshield  connected  verified  browser.origin-reputation\n    \
         Example Shield: Origin reputation\n"
    );
    let mut daemon = FakeDaemon::with(vec![listing.clone()]);
    let outcome = drive(&["list", "--json"], &mut daemon, &mut piped(&[]));
    assert_eq!(
        serde_json::from_str::<Value>(outcome.out.trim()).ok(),
        Some(listing)
    );
    assert_eq!(daemon.paths(), ["/v1/integrations/providers"]);
}

#[test]
fn a_piped_key_connects_with_yes_and_only_the_answer_on_stdout() {
    let mut daemon = FakeDaemon::with(vec![connect_preview(), json!({"provider_id": PROVIDER})]);
    let words = [
        "connect",
        PROVIDER,
        "--key-stdin",
        "--share",
        "page_title",
        "--yes",
        "--json",
    ];
    let outcome = drive(
        &words,
        &mut daemon,
        &mut piped(&["  synthetic-key-value \n"]),
    );
    assert_eq!(outcome.code, 0, "{}", outcome.err);
    assert_eq!(outcome.err, "");
    assert_eq!(
        daemon.paths(),
        [
            format!("{BASE}/connect/preview").as_str(),
            format!("{BASE}/connect").as_str()
        ]
    );
    let (_, _, body, timeout) = &daemon.calls[1];
    assert_eq!(
        body,
        &json!({"key": "synthetic-key-value", "proof": "proof-1", "enabled_opt_in_facts": ["page_title"]})
    );
    assert_eq!(*timeout, PROVIDER_CALL_TIMEOUT_MS);
}

#[test]
fn the_key_is_read_before_any_request_and_refusals_change_nothing() {
    let cases: [(&[&str], FakePrompt, &str); 4] = [
        (
            &["connect", PROVIDER, "--key-stdin", "--json"],
            terminal("", &[]),
            "key_stdin_needs_a_pipe",
        ),
        (
            &["connect", PROVIDER, "--json"],
            piped(&["synthetic-key-value"]),
            "terminal_required",
        ),
        (
            &["connect", PROVIDER, "--key-stdin", "--json"],
            piped(&["   "]),
            "provider_key_missing",
        ),
        (
            &["connect", PROVIDER, "--json"],
            FakePrompt {
                hidden: Err(()),
                ..terminal("", &[])
            },
            "terminal_required",
        ),
    ];
    for (words, mut prompt, code) in cases {
        let mut daemon = FakeDaemon::default();
        let outcome = drive(words, &mut daemon, &mut prompt);
        assert_eq!(outcome.error_code(), code, "{words:?}");
        assert!(daemon.calls.is_empty(), "{words:?} called the daemon");
    }
}

#[test]
fn a_piped_key_without_yes_previews_then_refuses() {
    let mut daemon = FakeDaemon::with(vec![connect_preview()]);
    let words = ["connect", PROVIDER, "--key-stdin"];
    let outcome = drive(&words, &mut daemon, &mut piped(&["synthetic-key-value"]));
    assert_eq!(outcome.code, 2);
    assert!(outcome
        .out
        .contains("Only these hosts are called: api.exampleshield.test"));
    assert!(outcome.err.starts_with("confirmation_required:"));
    assert_eq!(daemon.calls.len(), 1);
}

#[test]
fn an_unoffered_fact_is_refused_after_the_preview() {
    let mut daemon = FakeDaemon::with(vec![connect_preview()]);
    let words = [
        "connect",
        PROVIDER,
        "--key-stdin",
        "--yes",
        "--json",
        "--share",
        "cookies",
    ];
    let outcome = drive(&words, &mut daemon, &mut piped(&["synthetic-key-value"]));
    assert_eq!(outcome.error_code(), "invalid_request");
    assert_eq!(daemon.calls.len(), 1);
}

#[test]
fn a_typed_key_is_hidden_and_the_person_confirms() {
    let answer = json!({"summary": {"id": PROVIDER}});
    let mut daemon = FakeDaemon::with(vec![connect_preview(), answer]);
    let mut prompt = terminal("synthetic-key-value\n", &["y\n"]);
    let outcome = drive(&["connect", PROVIDER], &mut daemon, &mut prompt);
    assert_eq!(outcome.code, 0, "{}", outcome.err);
    assert_eq!(prompt.hidden_reads, 1);
    assert!(outcome.err.starts_with("Provider key (not shown): \n"));
    assert!(!outcome.out.contains("synthetic-key-value"));
    assert!(!outcome.err.contains("synthetic-key-value"));
    assert!(outcome
        .out
        .ends_with("provider.exampleshield is connected.\n"));
    assert_eq!(daemon.calls[1].2["key"], "synthetic-key-value");
}

#[test]
fn a_declined_disconnect_changes_nothing() {
    let preview = json!({"provider_id": PROVIDER, "challenge": "proof-2"});
    let mut daemon = FakeDaemon::with(vec![preview]);
    let mut prompt = terminal("", &["n\n"]);
    let outcome = drive(&["disconnect", PROVIDER], &mut daemon, &mut prompt);
    assert_eq!(outcome.code, 2);
    assert!(outcome
        .out
        .contains("deletes its key and every cached answer"));
    assert!(outcome.err.starts_with("cancelled:"));
    assert_eq!(
        daemon.paths(),
        [format!("{BASE}/disconnect/preview").as_str()]
    );
}

#[test]
fn a_preview_without_a_challenge_is_refused() {
    let mut daemon = FakeDaemon::with(vec![json!({"provider_id": PROVIDER})]);
    let words = ["disconnect", PROVIDER, "--yes", "--json"];
    let outcome = drive(&words, &mut daemon, &mut piped(&[]));
    assert_eq!(outcome.error_code(), "daemon_schema_invalid");
    assert_eq!(daemon.calls.len(), 1);
}

#[test]
fn settings_send_the_baseline_to_the_preview_and_the_proof_to_the_apply() {
    let detail = json!({
        "summary": {"capabilities": ["browser.origin-reputation", "browser.download"]},
        "settings": [{"capability": "browser.download", "effect": "enforce",
                      "require_fresh_check": false, "quieted_reason_codes": ["x"]}],
        "enabled_opt_in_facts": ["page_title"],
        "settings_baseline": "base-1",
    });
    let preview = json!({"provider_id": PROVIDER, "challenge": "proof-3", "settings": []});
    let mut daemon = FakeDaemon::with(vec![detail, preview, json!({"provider_id": PROVIDER})]);
    let words = [
        "settings",
        PROVIDER,
        "--enforce-blocks",
        "off",
        "--require-fresh",
        "browser.download",
        "ON",
        "--yes",
    ];
    let outcome = drive(&words, &mut daemon, &mut piped(&[]));
    assert_eq!(outcome.code, 0, "{}", outcome.err);
    let rows = json!([
        {"capability": "browser.download", "effect": "tighten",
         "require_fresh_check": true, "quieted_reason_codes": ["x"]},
        {"capability": "browser.origin-reputation", "effect": "tighten",
         "require_fresh_check": false, "quieted_reason_codes": []},
    ]);
    let asked =
        json!({"settings": rows, "enabled_opt_in_facts": ["page_title"], "baseline": "base-1"});
    assert_eq!(daemon.calls[1].2, asked);
    let applied =
        json!({"settings": rows, "enabled_opt_in_facts": ["page_title"], "proof": "proof-3"});
    assert_eq!(daemon.calls[2].2, applied);
    assert!(outcome
        .out
        .ends_with("Settings applied to provider.exampleshield.\n"));
}

#[test]
fn a_bad_effect_level_is_refused_before_the_preview() {
    let detail = json!({"settings": []});
    let mut daemon = FakeDaemon::with(vec![detail]);
    let words = [
        "settings",
        PROVIDER,
        "--effect",
        "browser.x",
        "allow",
        "--yes",
        "--json",
    ];
    let outcome = drive(&words, &mut daemon, &mut piped(&[]));
    assert_eq!(outcome.error_code(), "invalid_request");
    assert_eq!(daemon.calls.len(), 1);
}

#[test]
fn no_opt_in_clears_the_shared_facts() {
    let change = SettingsChange {
        no_opt_in: true,
        shares: Some(vec!["page_title".to_owned()]),
        ..SettingsChange::default()
    };
    let detail = json!({"enabled_opt_in_facts": ["page_title"]});
    let detail = detail.as_object().cloned().unwrap_or_default();
    let request = super::settings::requested(&detail, &change).expect("request");
    assert_eq!(request["enabled_opt_in_facts"], json!([]));
}

#[test]
fn a_test_lookup_trims_the_origin_and_waits_on_the_provider() {
    let answer = json!({"provider_id": PROVIDER, "capability": DEFAULT_CAPABILITY,
                        "signal": {"verdict": "danger", "reason_codes": ["phishing"]}});
    let mut daemon = FakeDaemon::with(vec![answer]);
    let words = ["test", PROVIDER, "--origin", " https://shop.example.test "];
    let outcome = drive(&words, &mut daemon, &mut piped(&[]));
    assert_eq!(outcome.code, 0);
    let (_, path, body, timeout) = &daemon.calls[0];
    assert_eq!(path, &format!("{BASE}/test"));
    assert_eq!(body["origin"], "https://shop.example.test");
    assert_eq!(*timeout, PROVIDER_CALL_TIMEOUT_MS);
    assert!(outcome
        .out
        .starts_with("provider.exampleshield answered danger for browser.origin-reputation (reasons: phishing).\n"));
}

#[test]
fn status_shows_settings_and_the_week_of_noise() {
    let answer = json!({
        "summary": {"id": PROVIDER, "state": "connected", "verified": false, "capabilities": []},
        "shares": ["origin"], "last_verified_at_ms": 1_764_892_800_000_i64,
        "settings": [{"capability": "browser.download", "effect": "observe", "require_fresh_check": true}],
        "noise": {"reviews": 4, "allowed_through": 1, "blocks": 2, "would_have_reviewed": 3,
                  "quieted_reason_codes": {"zeta": 1, "alpha": 2}},
    });
    let text = render::detail(answer.as_object().expect("object"));
    assert_eq!(
        text,
        "provider.exampleshield  connected  unverified  no capabilities\n  \
         Shares: origin\n  Opt-in facts shared: none\n  \
         browser.download: observe, fresh check required\n  \
         Key last verified: 2025-12-05 00:00:00 UTC\n  \
         Last 7 days: 4 reviews (1 allowed through), 2 blocks, 3 held back by observe\n  \
         Quieted to findings: alpha (2), zeta (1)\n"
    );
}
