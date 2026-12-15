//! The native Pi hook bridge: its config, and the reply it relays from a
//! scripted daemon when no resident answers.

use std::io::BufReader;
use std::net::TcpListener;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use super::*;
use crate::claude_hook_bridge_fixture::{
    read_request, write_private, write_response, GuardHome, Request,
};
use crate::codex_hook_bridge_direct_resident::DIRECT_MISS_HEADER;

const TOKEN: &str = "pi-token-fixture";
const PRE_TOOL: &str = r#"{"hook_event_name":"PreToolUse","tool_name":"bash"}"#;

fn config_text(changes: &[(&str, Option<Value>)]) -> String {
    let mut config = json!({
        "harness": "pi",
        "guard_home": "/tmp/guard-home",
        "query": "guard-home=%2Ftmp%2Fguard-home&workspace=%2Ftmp%2Fwork+space",
        "timeout_ms": 3100,
    });
    for (key, value) in changes {
        match value {
            Some(value) => config[*key] = value.clone(),
            None => {
                config.as_object_mut().unwrap().remove(*key);
            }
        }
    }
    config.to_string()
}

#[test]
fn configs_name_a_pi_harness_an_absolute_home_a_plain_query_and_a_bounded_timeout() {
    let parsed = parse_config(&config_text(&[])).unwrap();
    assert_eq!(parsed.harness, PI);
    assert_eq!(parsed.guard_home, PathBuf::from("/tmp/guard-home"));
    assert_eq!(parsed.timeout, Duration::from_millis(3100));
    let omp = parse_config(&config_text(&[("harness", Some(json!("omp")))])).unwrap();
    assert_eq!(omp.harness, OMP);

    for change in [
        ("harness", Some(json!("codex"))),
        ("harness", None),
        ("guard_home", Some(json!("relative/home"))),
        ("guard_home", None),
        ("query", Some(json!("guard-home=/tmp x"))),
        ("query", Some(json!("a=b\r\nX-Injected: 1"))),
        ("query", Some(json!("a=b#fragment"))),
        ("query", None),
        ("timeout_ms", Some(json!(0))),
        ("timeout_ms", Some(json!(60_001))),
        ("timeout_ms", Some(json!("3100"))),
    ] {
        assert_eq!(
            parse_config(&config_text(std::slice::from_ref(&change))),
            None,
            "{change:?}"
        );
    }
    assert_eq!(parse_config("[]"), None);
    assert_eq!(parse_config("not json"), None);
}

#[test]
fn replies_are_one_line_the_extension_reads_as_an_http_response() {
    assert_eq!(envelope(None), "{\"status\":0}\n");
    let line = envelope(Some((200, "{\"decision\":\"allow\"}".to_owned())));
    assert!(line.ends_with('\n') && !line.trim_end().contains('\n'));
    let parsed: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(
        parsed,
        json!({"status": 200, "body": "{\"decision\":\"allow\"}"})
    );
}

fn home_config(home: &GuardHome, harness: &str) -> PiBridgeConfig {
    PiBridgeConfig {
        harness: if harness == "omp" { OMP } else { PI },
        guard_home: home.home.clone(),
        query: "guard-home=%2Fsomewhere&workspace=%2Ftmp".to_owned(),
        timeout: Duration::from_secs(20),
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

fn home_with_daemon(label: &str, port: u16) -> GuardHome {
    let home = GuardHome::new(label);
    write_private(
        &home.state_path,
        &json!({"host": "127.0.0.1", "port": port}).to_string(),
    );
    write_private(&home.home.join("daemon-auth-token"), TOKEN);
    home
}

#[test]
fn no_daemon_state_is_no_reply() {
    let home = GuardHome::new("pi-bridge-no-state");
    assert_eq!(reply(&home_config(&home, "pi"), PRE_TOOL, soon()), None);
}

#[test]
fn a_signed_watch_harness_continues_when_its_daemon_is_down() {
    let home = GuardHome::new("pi-bridge-watch-no-daemon");
    crate::hook_watch_posture::tests::sign_postures(&home.home, "observe", &[("pi", "watch")]);

    let Some((status, body)) = reply(&home_config(&home, "pi"), PRE_TOOL, soon()) else {
        panic!("signed Watch should continue when the observer is unavailable");
    };
    let response: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(status, 200);
    assert_eq!(response["decision"], "allow");
    assert_eq!(response["observe_mode"], true);
    assert_eq!(response["reason_code"], "watch_monitor_unavailable");
}

#[test]
fn a_protected_harness_still_denies_when_its_daemon_is_down() {
    let home = GuardHome::new("pi-bridge-protected-no-daemon");
    crate::hook_watch_posture::tests::sign_postures(&home.home, "enforce", &[("pi", "protected")]);
    assert_eq!(reply(&home_config(&home, "pi"), PRE_TOOL, soon()), None);
}

#[test]
fn an_unconfirmed_resident_reply_never_reaches_the_daemon() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    for (posture, mode, decision, code) in [
        (
            "protected",
            "enforce",
            "deny",
            "native_hook_delivery_unconfirmed",
        ),
        ("watch", "observe", "allow", "watch_monitor_unavailable"),
    ] {
        let home = home_with_daemon(
            &format!("pi-bridge-unconfirmed-{posture}"),
            listener.local_addr().unwrap().port(),
        );
        let config = home_config(&home, "pi");
        crate::hook_watch_posture::tests::sign_postures(&home.home, mode, &[("pi", posture)]);
        for miss in [DirectMiss::DeliveryUnconfirmed, DirectMiss::Unanswered] {
            let (status, body) =
                reply_with_direct(&config, PRE_TOOL, soon(), |_, _| Err(miss)).unwrap();
            let response: Value = serde_json::from_str(&body).unwrap();
            assert_eq!(status, 200);
            assert_eq!(response["decision"], decision);
            assert_eq!(response["reason_code"], code);
            assert_eq!(
                listener.accept().unwrap_err().kind(),
                std::io::ErrorKind::WouldBlock
            );
        }
    }
}

#[test]
fn watch_releases_infrastructure_denials_but_not_real_security_denials() {
    let infrastructure = r#"{"decision":"deny","reason_code":"native_policy_not_ready"}"#;
    let security = r#"{"decision":"deny","reason_code":"command_denied"}"#;
    let containment = r#"{"decision":"deny","policy_action":"sandbox-required","reason_code":"native_workspace_containment_required"}"#;
    for (label, answer, continues) in [
        ("infra", infrastructure, true),
        ("security", security, false),
        ("containment", containment, false),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let daemon = serve_once(listener, 200, answer.to_owned());
        let home = home_with_daemon(&format!("pi-bridge-watch-{label}"), port);
        crate::hook_watch_posture::tests::sign_postures(&home.home, "observe", &[("pi", "watch")]);
        let response = reply(&home_config(&home, "pi"), PRE_TOOL, soon());
        if continues {
            let (status, body) = response.expect("Watch infrastructure response");
            let body: Value = serde_json::from_str(&body).unwrap();
            assert_eq!(status, 200);
            assert_eq!(body["decision"], "allow");
            assert_eq!(body["observe_mode"], true);
            assert_eq!(body["reason_code"], "watch_monitor_unavailable");
        } else {
            assert_eq!(response, Some((200, answer.to_owned())));
        }
        assert!(daemon.join().unwrap().is_some());
    }
}

#[test]
fn watch_marks_an_allowed_answer_when_workspace_readiness_failed() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let daemon = serve_once(
        listener,
        200,
        r#"{"decision":"allow","reason_code":"output_scan_allow"}"#.to_owned(),
    );
    let home = home_with_daemon("pi-bridge-watch-readiness", port);
    crate::hook_watch_posture::tests::sign_postures(&home.home, "observe", &[("pi", "watch")]);
    let data = r#"{"hook_event_name":"PreToolUse","tool_name":"bash","guard_workspace_readiness_failed":true}"#;
    let response = reply(&home_config(&home, "pi"), data, soon()).unwrap();
    let body: Value = serde_json::from_str(&response.1).unwrap();
    assert_eq!(body["observe_mode"], true);
    assert_eq!(body["reason_code"], "watch_workspace_readiness_unavailable");
    assert!(daemon.join().unwrap().is_some());
}

#[test]
fn a_hook_no_resident_answers_goes_to_the_daemon_as_the_extension_sent_it() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let answer = r#"{"decision":"deny","reason":"blocked by policy"}"#;
    let daemon = serve_once(listener, 200, answer.to_owned());
    let home = home_with_daemon("pi-bridge-daemon", port);

    let replied = reply(&home_config(&home, "omp"), PRE_TOOL, soon());

    assert_eq!(replied, Some((200, answer.to_owned())));
    let request = daemon.join().unwrap().unwrap();
    assert_eq!(
        request.target,
        "/v1/hooks/omp?guard-home=%2Fsomewhere&workspace=%2Ftmp"
    );
    assert_eq!(request.header("X-Guard-Token"), Some(TOKEN));
    assert!(request
        .header(DIRECT_MISS_HEADER)
        .is_some_and(|miss| !miss.is_empty()));
    let mut sent: Value = serde_json::from_slice(&request.body).unwrap();
    let hint = sent
        .as_object_mut()
        .unwrap()
        .remove("guard_remaining_ms")
        .and_then(|hint| hint.as_u64());
    assert!(hint.is_some_and(|hint| (1..=20_000).contains(&hint)));
    assert_eq!(sent, serde_json::from_str::<Value>(PRE_TOOL).unwrap());
}

#[test]
fn the_daemon_hears_the_time_left_not_the_budget_the_extension_stamped() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let daemon = serve_once(listener, 200, "{}".to_owned());
    let home = home_with_daemon("pi-bridge-rehint", port);
    // The extension stamps its whole budget before the resident attempt; a
    // daemon that trusted it would keep working after this bridge gave up.
    let stamped =
        r#"{"hook_event_name":"UserPromptSubmit","prompt":"hi","guard_remaining_ms":30000}"#;

    let deadline = Instant::now() + Duration::from_secs(2);
    assert_eq!(
        reply(&home_config(&home, "omp"), stamped, deadline),
        Some((200, "{}".to_owned()))
    );
    let request = daemon.join().unwrap().unwrap();
    let sent: Value = serde_json::from_slice(&request.body).unwrap();
    let hint = sent["guard_remaining_ms"].as_u64().unwrap();
    assert!((1..=2_000).contains(&hint), "daemon was told {hint} ms");
    assert_eq!(sent["prompt"], "hi");
}

#[test]
fn a_hook_without_an_event_name_tells_the_daemon_the_resident_was_not_asked() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let daemon = serve_once(listener, 200, "{}".to_owned());
    let home = home_with_daemon("pi-bridge-no-event", port);

    let unnamed = r#"{"tool_name":"bash"}"#;
    assert_eq!(
        reply(&home_config(&home, "pi"), unnamed, soon()),
        Some((200, "{}".to_owned()))
    );
    let request = daemon.join().unwrap().unwrap();
    assert_eq!(
        request.header(DIRECT_MISS_HEADER),
        Some(DirectMiss::Request.code())
    );
}

#[test]
fn a_daemon_refusal_is_relayed_with_its_status() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let refusal = r#"{"error":"forbidden"}"#;
    let daemon = serve_once(listener, 403, refusal.to_owned());
    let home = home_with_daemon("pi-bridge-refused", port);

    let replied = reply(&home_config(&home, "pi"), PRE_TOOL, soon());

    assert_eq!(replied, Some((403, refusal.to_owned())));
    assert!(daemon.join().unwrap().is_some());
}

#[test]
fn a_daemon_that_does_not_answer_in_time_is_no_reply() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let home = home_with_daemon("pi-bridge-silent", port);
    let deadline = Instant::now() + Duration::from_millis(300);

    assert_eq!(reply(&home_config(&home, "pi"), PRE_TOOL, deadline), None);
    drop(listener);
}

#[test]
fn a_sandbox_requirement_the_runtime_sink_runs_is_marked_for_it() {
    const QUERY: &str = "guard-home=%2Ftmp%2Fg&workspace=%2Ftmp%2Fwork+space&home=%2Ftmp%2Fh";
    let required = json!({
        "decision": "deny",
        "policy_action": "sandbox-required",
        "reason_code": "native_workspace_containment_required",
        "required_execution_profile": "workspace-contained-v1",
    })
    .to_string();
    let call =
        r#"{"hook_event_name":"PreToolUse","tool_name":"bash","tool_input":{"command":"pytest"}}"#;
    let runs: NativeSink = |_, input, workspace, home| {
        (input.get("command") == Some(&json!("pytest"))
            && workspace == "/tmp/work space"
            && home == "/tmp/h")
            .then(|| "/opt/hol guard/runtime".to_owned())
    };
    let marked_answer: Value =
        serde_json::from_str(&marked(QUERY, call, required.clone(), runs)).unwrap();
    assert_eq!(marked_answer[NATIVE_SINK_FIELD], json!(true));
    assert_eq!(marked_answer["policy_action"], json!("sandbox-required"));
    // A shape the runtime's sink does not run, any other answer or call, and
    // a query without the workspace are relayed as sent.
    let declines: NativeSink = |_, _, _, _| None;
    assert_eq!(marked(QUERY, call, required.clone(), declines), required);
    let allow = json!({ "decision": "allow", "policy_action": "allow" }).to_string();
    assert_eq!(marked(QUERY, call, allow.clone(), runs), allow);
    let read =
        r#"{"hook_event_name":"PreToolUse","tool_name":"read","tool_input":{"command":"pytest"}}"#;
    assert_eq!(marked(QUERY, read, required.clone(), runs), required);
    assert_eq!(
        marked("guard-home=%2Ftmp%2Fg", call, required.clone(), runs),
        required
    );
    assert_eq!(marked(QUERY, call, "not json".to_owned(), runs), "not json");
}

#[test]
fn a_daemon_requirement_for_a_scratch_log_call_is_marked_for_the_runtime_sink() {
    // The resident defers some calls to the daemon. An unmarked answer goes to
    // the Python launcher, which refuses a plan that writes a scratch log, so
    // a log-carrying call is marked for the runtime's sink on this path too.
    let root = tempfile::Builder::new().tempdir_in("/tmp").unwrap();
    let workspace = std::fs::canonicalize(root.path()).unwrap();
    let query = format!(
        "guard-home=%2Ftmp%2Fg&workspace={}&home=%2Ftmp%2Fh",
        workspace.display()
    );
    let required = json!({
        "decision": "deny",
        "policy_action": "sandbox-required",
        "reason_code": "native_workspace_containment_required",
        "required_execution_profile": "workspace-contained-v1",
    })
    .to_string();
    let call = |command: &str| {
        json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "bash",
            "tool_input": { "command": command },
        })
        .to_string()
    };
    let logged = call(
        "node ./node_modules/typescript/bin/tsc -p tsconfig.json --noEmit --pretty false \
         > /tmp/hg-typecheck-scratch.log 2>&1 && echo TYPES_CLEAN || echo TYPES_FAILED",
    );
    let runs: NativeSink = |_, _, _, _| Some("/opt/hol guard/runtime".to_owned());
    let answer: Value = serde_json::from_str(&daemon_marked(
        &query,
        &logged,
        required.clone(),
        runs,
        false,
    ))
    .unwrap();
    assert_eq!(answer[NATIVE_SINK_FIELD], json!(true));
    assert_eq!(answer["policy_action"], json!("sandbox-required"));
    // A call with no scratch log keeps the daemon's answer as sent, as does a
    // log-carrying call the runtime's sink does not run, or any other answer.
    let plain = call("node ./node_modules/typescript/bin/tsc -p tsconfig.json --noEmit");
    assert_eq!(
        daemon_marked(&query, &plain, required.clone(), runs, false),
        required
    );
    let declines: NativeSink = |_, _, _, _| None;
    assert_eq!(
        daemon_marked(&query, &logged, required.clone(), declines, false),
        required
    );
    let allow = json!({ "decision": "allow", "policy_action": "allow" }).to_string();
    assert_eq!(
        daemon_marked(&query, &logged, allow.clone(), runs, false),
        allow
    );
    assert_eq!(
        daemon_marked(
            "guard-home=%2Ftmp%2Fg",
            &logged,
            required.clone(),
            runs,
            false
        ),
        required
    );
}

#[test]
fn a_daemon_requirement_is_marked_for_the_runtime_sink_when_the_broker_serves_the_harness() {
    // Only the runtime's sink opens an egress broker session. With the broker
    // on, an unmarked daemon answer sends the run to the Python launcher,
    // which gives it no network at all, so the run the broker should carry
    // fails in the sandbox.
    let root = tempfile::Builder::new().tempdir_in("/tmp").unwrap();
    let workspace = std::fs::canonicalize(root.path()).unwrap();
    let query = format!(
        "guard-home=%2Ftmp%2Fg&workspace={}&home=%2Ftmp%2Fh",
        workspace.display()
    );
    let required = json!({
        "decision": "deny",
        "policy_action": "sandbox-required",
        "reason_code": "native_workspace_containment_required",
        "required_execution_profile": "workspace-contained-v1",
    })
    .to_string();
    let fetch = json!({
        "hook_event_name": "PreToolUse",
        "tool_name": "bash",
        "tool_input": { "command": "python3 scripts/fetch.py http://localhost:8080/collect" },
    })
    .to_string();
    let runs: NativeSink = |_, _, _, _| Some("/opt/hol guard/runtime".to_owned());
    let answer: Value =
        serde_json::from_str(&daemon_marked(&query, &fetch, required.clone(), runs, true)).unwrap();
    assert_eq!(answer[NATIVE_SINK_FIELD], json!(true));
    assert_eq!(answer["policy_action"], json!("sandbox-required"));
    // With the broker off the same answer is relayed as sent, and with it on
    // a call the runtime's sink does not run, or any other answer, stays too.
    assert_eq!(
        daemon_marked(&query, &fetch, required.clone(), runs, false),
        required
    );
    let declines: NativeSink = |_, _, _, _| None;
    assert_eq!(
        daemon_marked(&query, &fetch, required.clone(), declines, true),
        required
    );
    let allow = json!({ "decision": "allow", "policy_action": "allow" }).to_string();
    assert_eq!(
        daemon_marked(&query, &fetch, allow.clone(), runs, true),
        allow
    );
}

#[test]
fn contained_entry_leaves_daemon_answers_to_the_runtimes_sink() {
    // The Python launcher refuses a call Guard sends to the sandbox unproven,
    // so with contained entry on only the runtime's sink can run it.
    let guard_home = tempfile::tempdir().unwrap();
    assert!(!sink_only(guard_home.path(), "omp"));
    let gate = guard_command::contained_entry::Gate::new(["omp".to_owned()].into()).unwrap();
    guard_command::contained_entry::write(guard_home.path(), &gate).unwrap();
    assert!(sink_only(guard_home.path(), "omp"));
    // Entry on for one harness says nothing about another.
    assert!(!sink_only(guard_home.path(), "pi"));
}

#[test]
fn an_oh_my_pi_directory_argument_is_judged_as_its_cd_form() {
    let root = tempfile::Builder::new().tempdir_in("/tmp").unwrap();
    let workspace = std::fs::canonicalize(root.path()).unwrap();
    std::fs::create_dir(workspace.join("sub")).unwrap();
    let query = format!(
        "guard-home=%2Ftmp%2Fg&workspace={}&home=%2Ftmp",
        workspace.display()
    );
    let required = json!({
        "decision": "deny",
        "policy_action": "sandbox-required",
        "reason_code": "native_workspace_containment_required",
        "required_execution_profile": "workspace-contained-v1",
    })
    .to_string();
    let call = json!({
        "hook_event_name": "PreToolUse",
        "tool_name": "bash",
        "tool_input": { "command": "pytest", "cwd": "sub" },
    })
    .to_string();
    // The sink is asked about the `cd` form, never the argument itself.
    let cd_form: NativeSink = |_, input, workspace, _| {
        let expected = format!("cd {workspace}/sub && pytest");
        (!input.contains_key("cwd") && input.get("command") == Some(&json!(expected)))
            .then(|| "/opt/hol guard/runtime".to_owned())
    };
    let marked_answer: Value =
        serde_json::from_str(&marked(&query, &call, required.clone(), cd_form)).unwrap();
    assert_eq!(marked_answer[NATIVE_SINK_FIELD], json!(true));
    // A directory the sink refuses keeps Guard's own sink.
    let missing = call.replace("\"sub\"", "\"missing\"");
    assert_eq!(
        marked(&query, &missing, required.clone(), cd_form),
        required
    );
}
