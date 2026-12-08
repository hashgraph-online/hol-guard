//! The native bounded hook bridge: Python parity for rendering, event names
//! and fail-closed output, the install-time config, and routing against a
//! scripted daemon.

use std::io::BufReader;
use std::net::TcpListener;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use std::path::PathBuf;

use super::config::{daemon_start_command, MANAGED_MARKER};
use super::pause::emergency_safe_response;
use super::*;
use crate::bounded_hook_bridge_render::Rendered;
use crate::bounded_hook_bridge_render::NATIVE_HARNESSES;
use crate::bounded_hook_bridge_render::{
    event_pauses_when_unavailable, failure_output, failure_output_for, failure_payload,
};
use crate::claude_hook_bridge_fixture::{
    read_request, write_private, write_response, GuardHome, Request,
};

const VECTORS: &str = include_str!("../testdata/bounded_hook_bridge/vectors.json");
const TOKEN: &str = "bounded-token-fixture";

fn vectors(section: &str) -> Vec<Value> {
    let all: Value = serde_json::from_str(VECTORS).unwrap();
    all[section].as_array().unwrap().clone()
}

fn text(case: &Value, key: &str) -> String {
    case[key].as_str().unwrap().to_owned()
}

fn parsed(source: &str) -> PyVal {
    let Ok(value) = pyjson::parse(source) else {
        panic!("vector JSON does not parse: {source}");
    };
    value
}

fn failed(event_name: &str) -> Route {
    Route::Fail {
        event_name: event_name.to_owned(),
        unmap: false,
    }
}

#[test]
fn daemon_answers_render_as_python_renders_them() {
    for case in vectors("render") {
        let response = parsed(&text(&case, "response"));
        let rendered = daemon_response_to_native(
            response.as_dict().unwrap(),
            &text(&case, "harness"),
            &text(&case, "event"),
            false,
            None,
        );
        let expected = Rendered {
            stdout: text(&case, "stdout"),
            stderr: text(&case, "stderr"),
            exit_code: i32::try_from(case["exit_code"].as_i64().unwrap()).unwrap(),
        };
        assert_eq!(rendered, Some(expected), "{case}");
    }
}

#[test]
fn event_names_match_python() {
    for case in vectors("event_names") {
        let input = text(&case, "text");
        assert_eq!(
            event_name(&input, &parsed(&input)),
            text(&case, "event"),
            "{input}"
        );
    }
}

#[test]
fn failure_output_matches_python() {
    for case in vectors("failures") {
        let (stdout, code) = failure_output(&text(&case, "harness"), &text(&case, "event"), false);
        assert_eq!(stdout, text(&case, "stdout"), "{case}");
        assert_eq!(
            i64::from(code),
            case["exit_code"].as_i64().unwrap(),
            "{case}"
        );
    }
}

pub(super) fn argv(items: &[&str]) -> Vec<String> {
    items.iter().map(|item| (*item).to_owned()).collect()
}

#[test]
fn only_the_installed_argv_shapes_carry_a_config() {
    assert_eq!(
        config_argument(&argv(&["py", "-I", "-c", "code", "{}"])),
        Some("{}")
    );
    assert_eq!(
        config_argument(&argv(&[
            "py",
            "-I",
            "-c",
            "code",
            "{}",
            "#",
            MANAGED_MARKER
        ])),
        Some("{}")
    );
    let refused: [&[&str]; 5] = [
        &["py", "-c", "code", "{}"],
        &["py", "-I", "-x", "code", "{}"],
        &["py", "-I", "-c", "code", "{}", "extra"],
        &["py", "-I", "-c", "code", "{}", "#", "OTHER"],
        &["py", "-I", "-c", "code", "{}", "x", MANAGED_MARKER],
    ];
    for items in refused {
        assert_eq!(config_argument(&argv(items)), None, "{items:?}");
    }
}

/// The config of an interpreter launch, as `run` parses it.
fn parse_config(argument: &str) -> Option<BridgeConfig> {
    parse_launch_config(argument, false)
}

pub(super) fn config_text(changes: &[(&str, Option<Value>)]) -> String {
    let mut config = json!({
        "python_executable": "/usr/bin/python3",
        "package_root": "/opt/guard",
        "guard_home": "/var/guard",
        "cli_args": ["guard", "hook", "--harness", "copilot"],
        "harness": "copilot",
        "timeout_seconds": 20,
        "frozen_launcher": false,
    });
    let fields = config.as_object_mut().unwrap();
    for (key, value) in changes {
        match value {
            Some(value) => fields.insert((*key).to_owned(), value.clone()),
            None => fields.remove(*key),
        };
    }
    config.to_string()
}

#[test]
fn configs_are_accepted_only_for_the_native_harnesses() {
    let accepted = parse_config(&config_text(&[]));
    assert_eq!(
        accepted,
        Some(BridgeConfig {
            harness: "copilot".to_owned(),
            guard_home: PathBuf::from("/var/guard"),
            timeout: Duration::from_secs(20),
            start_command: daemon_start_command(
                "/usr/bin/python3",
                "/opt/guard",
                "/var/guard",
                &["guard", "hook", "--harness", "copilot"],
                false,
            ),
        })
    );
    let started = parse_config(&config_text(&[(
        "start_command",
        Some(json!(["py", "-I"])),
    )]));
    assert_eq!(
        started.map(|config| config.start_command),
        Some(argv(&["py", "-I"]))
    );
    for harness in NATIVE_HARNESSES {
        let config = parse_config(&config_text(&[("harness", Some(json!(harness)))]));
        assert_eq!(
            config.map(|config| config.harness),
            Some(harness.to_owned())
        );
    }
    let fractional = parse_config(&config_text(&[("timeout_seconds", Some(json!(0.5)))]));
    assert_eq!(
        fractional.map(|config| config.timeout),
        Some(Duration::from_millis(500))
    );
    assert!(parse_config(&config_text(&[("frozen_launcher", None)])).is_some());
}

#[test]
fn a_config_without_a_start_command_gets_the_one_install_writes() {
    let cli_args = [
        "guard",
        "hook",
        "--home",
        "/nonexistent-guard/user",
        "--harness",
        "copilot",
    ];
    let command = daemon_start_command(
        "/usr/bin/python3",
        "/nonexistent-guard/pkg'q",
        "/nonexistent-guard/home",
        &cli_args,
        false,
    );
    assert_eq!(command[..3], argv(&["/usr/bin/python3", "-I", "-c"]));
    assert!(command[3].contains(r#"sys.path.insert(0, "/nonexistent-guard/pkg'q")"#));
    assert!(command[3].contains("native_daemon_manage import schedule_guard_daemon_recovery"));
    assert!(command[3]
        .contains("Path('/nonexistent-guard/home'),home_dir=Path('/nonexistent-guard/user')"));
    let frozen = daemon_start_command(
        "/opt/hol-guard",
        "/opt/guard",
        "/nonexistent-guard/home",
        &cli_args,
        true,
    );
    assert_eq!(
        frozen,
        argv(&[
            "/opt/hol-guard",
            "--_hol-guard-codex-daemon-recover",
            r#"{"guard_home":"/nonexistent-guard/home","home_dir":"/nonexistent-guard/user"}"#,
        ])
    );
}

#[test]
fn configs_python_refuses_or_handles_elsewhere_are_not_native() {
    let refused: [(&str, Option<Value>); 15] = [
        ("harness", Some(json!("Hermes"))),
        ("harness", Some(json!("grok"))),
        ("timeout_seconds", Some(json!(0))),
        ("timeout_seconds", Some(json!(-1))),
        ("timeout_seconds", Some(json!(true))),
        ("timeout_seconds", Some(json!("20"))),
        ("frozen_launcher", Some(json!(true))),
        ("frozen_launcher", Some(json!("no"))),
        ("cli_args", Some(json!(["guard", 1]))),
        ("cli_args", Some(json!("guard hook"))),
        ("guard_home", Some(json!("relative/guard"))),
        ("python_executable", None),
        ("package_root", Some(json!(null))),
        ("start_command", Some(json!("guard daemon"))),
        ("start_command", Some(json!(["guard", 1]))),
    ];
    for (key, value) in refused {
        let config = config_text(&[(key, value)]);
        assert_eq!(parse_config(&config), None, "{config}");
    }
    for config in ["[]", "{", "\"text\"", ""] {
        assert_eq!(parse_config(config), None, "{config}");
    }
}

#[test]
fn prepared_hooks_keep_python_decoding() {
    let prepared = prepare(b"\xef\xbb\xbf{\"hook_event_name\":\"user_prompt_submit\"}").unwrap();
    assert_eq!(prepared.event_name, "UserPromptSubmit");
    assert!(parsed(&prepared.data).as_dict().is_some());
    let refused = |event_name: &str, reason| {
        Err(Route::Refuse {
            event_name: event_name.to_owned(),
            reason,
            unmap: false,
        })
    };
    assert_eq!(
        prepare(b"{\"hook_event_name\":\"PostToolUse\",\"x\":\"\xff\"}"),
        refused("PreToolUse", FAILURE_REASON)
    );
    assert_eq!(prepare(b"[]"), refused("PreToolUse", FAILURE_REASON));
    assert_eq!(
        prepare(br#"[{"hook_event_name":"PostToolUse"}]"#),
        refused("PostToolUse", FAILURE_REASON)
    );
    assert_eq!(prepare(b"not json"), refused("PreToolUse", FAILURE_REASON));
    let mut oversized = br#"{"hook_event_name":"PostToolUse","a":""#.to_vec();
    oversized.resize(MAX_HOOK_INPUT_BYTES + 1, b'x');
    assert_eq!(prepare(&oversized), refused("PostToolUse", OVERSIZE_REASON));
    let surrogate = prepare(br#"{"hook_event_name":"PreToolUse","x":"\uD800"}"#).unwrap();
    assert!(surrogate.mapped && !surrogate.collision);
    assert!(surrogate
        .data
        .starts_with(r#"{"hook_event_name":"PreToolUse","x":"\ud800","#));
}

fn bridge_config(home: &GuardHome, harness: &str) -> BridgeConfig {
    BridgeConfig {
        harness: harness.to_owned(),
        guard_home: home.home.clone(),
        timeout: Duration::from_secs(20),
        start_command: Vec::new(),
    }
}

/// A bridge whose daemon-start command is the shell `script`.
fn starting_bridge(home: &GuardHome, script: &str) -> BridgeConfig {
    BridgeConfig {
        start_command: argv(&["/bin/sh", "-c", script]),
        ..bridge_config(home, "copilot")
    }
}

fn soon() -> Instant {
    Instant::now() + Duration::from_secs(20)
}

/// Answer one hook POST with `status` and `body`, returning the request.
fn serve_once(listener: TcpListener, status: u16, body: String) -> JoinHandle<Option<Request>> {
    std::thread::spawn(move || {
        let (stream, _) = listener.accept().ok()?;
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let mut writer = stream.try_clone().unwrap();
        let request = read_request(&mut BufReader::new(stream))?;
        write_response(&mut writer, status, &body, true);
        Some(request)
    })
}

fn home_with_endpoint(label: &str, host: &str, port: u16, token: bool) -> GuardHome {
    let home = GuardHome::new(label);
    write_private(
        &home.state_path,
        &json!({"host": host, "port": port}).to_string(),
    );
    if token {
        write_private(&home.home.join(TOKEN_FILE), TOKEN);
    }
    home
}

const PRE_TOOL: &[u8] = br#"{"hook_event_name":"PreToolUse","tool_name":"Bash"}"#;

/// What the resident answers a bounded bridge with under the ratified
/// emergency-safe profile: the finished harness payload, which the bridge
/// writes as it stands.
const CONTINUE_REASON: &str =
    "HOL Guard is unavailable; this read-only Guard command is allowed by the emergency-safe profile.";

fn pre_tool_prepared(mapped: bool, collision: bool) -> Prepared {
    Prepared {
        data: String::from_utf8(PRE_TOOL.to_vec()).unwrap(),
        event_name: "PreToolUse".to_owned(),
        mapped,
        collision,
    }
}

#[test]
fn an_emergency_safe_continue_is_written_as_the_resident_sent_it() {
    let prepared = pre_tool_prepared(false, false);
    // The resident answers a finished harness payload. Nothing reviewed the
    // call and there is no decision to restyle, so the bridge writes what it
    // was sent, down to the order the keys came in. The last answer is the
    // one the resident builds for a generic harness, serialized the way it
    // serializes it: `serde_json` maps are sorted in this workspace, so
    // `continue` is followed by `hookSpecificOutput` and only then by
    // `systemMessage`.
    for answer in [
        r#"{"permissionDecision":"allow"}"#.to_owned(),
        format!(r#"{{"decision":"allow","reason":"{CONTINUE_REASON}"}}"#),
        format!(
            concat!(
                r#"{{"continue":true,"systemMessage":"{}","#,
                r#""hookSpecificOutput":{{"hookEventName":"PreToolUse"}}}}"#,
            ),
            CONTINUE_REASON
        ),
        json!({
            "continue": true,
            "systemMessage": CONTINUE_REASON,
            "hookSpecificOutput": {"hookEventName": "PreToolUse"},
        })
        .to_string(),
    ] {
        assert_eq!(
            emergency_safe_response(&prepared, &answer, soon()),
            Some(Route::Respond {
                stdout: format!("{answer}\n"),
                stderr: String::new(),
                exit_code: 0,
            }),
            "{answer}"
        );
    }
}

#[test]
fn an_emergency_safe_continue_writes_what_the_pause_would_have_written() {
    // The payload the resident answers is the one `_emit_failure` writes for
    // an event that does not pause. The resident builds it through
    // `serde_json`, whose maps this workspace keeps sorted, so the bridge
    // writes a generic harness its keys sorted rather than in the order
    // `failure_output_for` lists them. Every harness reads the payload as
    // JSON, where that order carries no meaning, so the two are compared as
    // the payloads they are.
    let prepared = pre_tool_prepared(false, false);
    for (harness, answer) in [
        ("copilot", json!({"permissionDecision": "allow"})),
        (
            "openclaw",
            json!({"decision": "allow", "reason": CONTINUE_REASON}),
        ),
        (
            "hermes",
            json!({"decision": "allow", "reason": CONTINUE_REASON}),
        ),
        (
            "kimi",
            json!({
                "continue": true,
                "systemMessage": CONTINUE_REASON,
                "hookSpecificOutput": {"hookEventName": "PostToolUse"},
            }),
        ),
    ] {
        let (_, exit_code) = failure_payload(harness, "PostToolUse", CONTINUE_REASON);
        let (expected, _) = failure_output_for(harness, "PostToolUse", CONTINUE_REASON, false);
        let Some(Route::Respond {
            stdout,
            stderr,
            exit_code: answered_exit_code,
        }) = emergency_safe_response(&prepared, &answer.to_string(), soon())
        else {
            panic!("{harness} did not continue");
        };
        assert_eq!(stderr, String::new(), "{harness}");
        assert_eq!(answered_exit_code, exit_code, "{harness}");
        assert!(stdout.ends_with('\n'), "{harness}");
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&stdout).unwrap(),
            serde_json::from_str::<serde_json::Value>(&expected).unwrap(),
            "{harness}"
        );
    }
}

#[test]
fn an_answer_the_bridge_cannot_write_back_pauses_the_hook() {
    let deadline = soon();
    let answer = json!({"permissionDecision": "allow"}).to_string();
    // Not a mapping, and text that is not an answer at all.
    for other in ["[]", "\"allow\"", "42", "not json", ""] {
        assert_eq!(
            emergency_safe_response(&pre_tool_prepared(false, false), other, deadline),
            None,
            "{other}"
        );
    }
    // A lone surrogate beside its mapped range cannot be written back. A
    // genuine character from that range on its own needs no unmapping, so it
    // is written back like any other hook.
    assert_eq!(
        emergency_safe_response(&pre_tool_prepared(true, true), &answer, deadline),
        None
    );
    assert!(emergency_safe_response(&pre_tool_prepared(false, true), &answer, deadline).is_some());
    // An answer that arrives past the deadline is no answer.
    assert_eq!(
        emergency_safe_response(&pre_tool_prepared(false, false), &answer, Instant::now()),
        None
    );
    assert!(emergency_safe_response(&pre_tool_prepared(true, false), &answer, deadline).is_some());
}

#[test]
fn only_a_hook_the_bridge_would_pause_is_asked_about() {
    // The ask stands in for the pause, so it is made only where there is one.
    for event_name in ["PreToolUse", "UserPromptSubmit", "PermissionRequest"] {
        assert!(event_pauses_when_unavailable(event_name), "{event_name}");
    }
    for event_name in ["PostToolUse", "Stop", "SessionStart"] {
        assert!(!event_pauses_when_unavailable(event_name), "{event_name}");
    }
}

#[test]
fn configs_without_a_start_command_fail_closed_when_no_daemon_answers() {
    let fail = failed("PreToolUse");
    let home = GuardHome::new("bounded-no-state");
    assert_eq!(
        route_hook(&bridge_config(&home, "copilot"), PRE_TOOL, soon()),
        fail
    );
    let tokenless = home_with_endpoint("bounded-no-token", "127.0.0.1", 9, false);
    assert_eq!(
        route_hook(&bridge_config(&tokenless, "copilot"), PRE_TOOL, soon()),
        fail
    );
    let remote = home_with_endpoint("bounded-remote", "192.0.2.1", 9, true);
    assert_eq!(
        route_hook(&bridge_config(&remote, "copilot"), PRE_TOOL, soon()),
        fail
    );
}

#[test]
fn a_started_daemon_answers_the_hook() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let answer = r#"{"policy_action":"block","reason":"blocked by policy"}"#;
    let daemon = serve_once(listener, 200, answer.to_owned());
    let home = home_with_endpoint("bounded-started", "127.0.0.1", port, true);
    let staged = home.scratch("started-state.json");
    std::fs::rename(&home.state_path, &staged).unwrap();
    let script = format!("mv '{}' '{}'", staged.display(), home.state_path.display());

    let route = route_hook(&starting_bridge(&home, &script), PRE_TOOL, soon());

    assert!(
        // Copilot reports a deny on stdout and exits 0, as the client does.
        matches!(
            &route,
            Route::Respond { stdout, exit_code: 0, .. }
                if stdout.contains(r#""permissionDecision":"deny""#)
                    && stdout.contains("blocked by policy")
        ),
        "{route:?}"
    );
    assert!(daemon.join().unwrap().is_some());
}

#[test]
fn a_failed_start_fails_closed() {
    let home = GuardHome::new("bounded-start-failed");
    assert_eq!(
        route_hook(&starting_bridge(&home, "exit 1"), PRE_TOOL, soon()),
        failed("PreToolUse")
    );
}

#[test]
fn a_hook_without_time_for_a_start_fails_closed_without_starting() {
    let home = GuardHome::new("bounded-no-time");
    let marker = home.scratch("started");
    let script = format!(": > '{}'", marker.display());
    let deadline = Instant::now() + Duration::from_secs(1);

    let route = route_hook(&starting_bridge(&home, &script), PRE_TOOL, deadline);

    assert_eq!(route, failed("PreToolUse"));
    assert!(!marker.exists());
}

#[test]
fn unreadable_hooks_fail_closed_without_asking_even_past_the_deadline() {
    let home = GuardHome::new("bounded-unreadable");
    assert_eq!(
        route_hook(&bridge_config(&home, "kimi"), b"[]", Instant::now()),
        Route::Refuse {
            event_name: "PreToolUse".to_owned(),
            reason: FAILURE_REASON,
            unmap: false,
        }
    );
}

#[test]
fn a_spent_deadline_fails_closed_for_the_hook_event() {
    let home = GuardHome::new("bounded-spent");
    let prompt = br#"{"hook_event_name":"UserPromptSubmit","prompt":"hi"}"#;
    assert_eq!(
        route_hook(&bridge_config(&home, "zcode"), prompt, Instant::now()),
        failed("UserPromptSubmit")
    );
}

#[test]
fn the_daemon_answer_is_rendered_natively() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let answer = r#"{"policy_action":"block","reason":"blocked by policy"}"#;
    let daemon = serve_once(listener, 200, answer.to_owned());
    let home = home_with_endpoint("bounded-answer", "127.0.0.1", port, true);

    let route = route_hook(&bridge_config(&home, "kimi"), PRE_TOOL, soon());

    let expected = daemon_response_to_native(
        parsed(answer).as_dict().unwrap(),
        "kimi",
        "PreToolUse",
        false,
        None,
    )
    .unwrap();
    assert_eq!(
        route,
        Route::Respond {
            stdout: expected.stdout,
            stderr: "blocked by policy".to_owned(),
            exit_code: 2,
        }
    );
    let request = daemon.join().unwrap().unwrap();
    assert_eq!(request.target, "/v1/hooks/kimi");
    assert_eq!(request.header("X-Guard-Token"), Some(TOKEN));
    let sent = parsed(std::str::from_utf8(&request.body).unwrap());
    assert_eq!(sent.get("tool_name"), Some(&PyVal::Str("Bash".to_owned())));
}

#[test]
fn a_hermes_answer_is_the_flat_decision_hermes_reads() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let answer = r#"{"policy_action":"review","reason":" held for review "}"#;
    let daemon = serve_once(listener, 200, answer.to_owned());
    let home = home_with_endpoint("bounded-hermes", "127.0.0.1", port, true);
    let pre_tool_call = br#"{"hook_event_name":"pre_tool_call","tool_name":"terminal"}"#;

    let route = route_hook(&bridge_config(&home, "hermes"), pre_tool_call, soon());

    assert_eq!(
        route,
        Route::Respond {
            stdout: r#"{"decision":"block","reason":"held for review"}"#.to_owned(),
            stderr: String::new(),
            exit_code: 2,
        }
    );
    let request = daemon.join().unwrap().unwrap();
    assert_eq!(request.target, "/v1/hooks/hermes");
}

#[test]
fn a_daemon_that_failed_without_a_start_command_is_not_asked_again() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let daemon = serve_once(listener, 500, "{}".to_owned());
    let home = home_with_endpoint("bounded-refused", "127.0.0.1", port, true);

    let route = route_hook(&bridge_config(&home, "devin"), PRE_TOOL, soon());

    assert_eq!(route, failed("PreToolUse"));
    assert!(daemon.join().unwrap().is_some());
}

#[test]
fn an_answer_the_bridge_cannot_render_fails_closed() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let answer = r#"{"policy_action":"block","reason":["listed"]}"#;
    let daemon = serve_once(listener, 200, answer.to_owned());
    let home = home_with_endpoint("bounded-unrendered", "127.0.0.1", port, true);

    let route = route_hook(&bridge_config(&home, "devin"), PRE_TOOL, soon());

    assert_eq!(route, failed("PreToolUse"));
    assert!(daemon.join().unwrap().is_some());
}

#[path = "bounded_hook_bridge_surrogate_tests.rs"]
mod surrogates;

/// The home the bridge was launched against travels into the recovery command
/// an authority block carries, so a person on an install the bare command
/// would not find repairs the one that is blocking them. The fixture's home is
/// never `<home>/.hol-guard`, which is the case the naming exists for.
#[test]
fn an_authority_block_names_the_home_the_bridge_read() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let answer = r#"{"policy_action":"block","reason":"HOL Guard blocked this action under the native command extension policy."}"#;
    let daemon = serve_once(listener, 200, answer.to_owned());
    let home = home_with_endpoint("bounded-authority-home", "127.0.0.1", port, true);

    let route = route_hook(&bridge_config(&home, "zcode"), PRE_TOOL, soon());

    let Route::Respond { stderr, .. } = route else {
        panic!("the bridge did not answer: {route:?}");
    };
    let named = format!(
        "hol-guard command --guard-home {} controls recover-authority",
        crate::bounded_hook_bridge_remediation::quote_home(
            &home.home.to_string_lossy(),
            cfg!(windows)
        )
        .expect("the fixture home renders for the shell it would be pasted into")
    );
    assert!(stderr.contains(&named), "{stderr}");
    daemon.join().unwrap().unwrap();
}
