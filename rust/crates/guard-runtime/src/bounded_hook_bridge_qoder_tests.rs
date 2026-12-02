//! The Qoder answer of the native bounded bridge against a scripted daemon:
//! the approval a `PreToolUse` review waits for, and the deny envelope that
//! stays byte-identical when the wait denies or runs out.

use std::io::BufReader;
use std::net::TcpListener;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use serde_json::json;

use super::*;
use crate::claude_hook_bridge_fixture::{read_request, write_private, write_response, GuardHome};

const TOKEN: &str = "bounded-qoder-token-fixture";
const PRE_TOOL: &[u8] = br#"{"hook_event_name":"PreToolUse","tool_name":"Bash"}"#;
/// The resident-shaped review the daemon answers Qoder with: the deny
/// envelope plus the approval the wait names.
const REVIEW: &str = r#"{"policy_action":"review","reason":"held for review","approval_request_id":"req 1","hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"held for review"}}"#;
const ALLOW_DOCUMENT: &str = r#"{"approval_request_id":"req 1","browser_resolution_request_id":"req 1","decision":"allow","hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allow"},"policy_action":"allow","review_hint":"Approval received in HOL Guard. Qoder is resuming this action."}"#;

fn qoder_home(label: &str, port: u16) -> GuardHome {
    let home = GuardHome::new(label);
    write_private(
        &home.state_path,
        &json!({"host": "127.0.0.1", "port": port}).to_string(),
    );
    write_private(&home.home.join(TOKEN_FILE), TOKEN);
    home
}

fn qoder_config(home: &GuardHome) -> BridgeConfig {
    BridgeConfig {
        harness: "qoder".to_owned(),
        guard_home: home.home.clone(),
        timeout: Duration::from_secs(20),
        start_command: Vec::new(),
    }
}

fn soon() -> Instant {
    Instant::now() + Duration::from_secs(20)
}

/// Answer each request in turn with the next of `answers`, and return the
/// targets asked for.
fn serve(listener: TcpListener, answers: Vec<&'static str>) -> JoinHandle<Vec<String>> {
    std::thread::spawn(move || {
        let mut targets = Vec::new();
        for body in answers {
            let Ok((stream, _)) = listener.accept() else {
                break;
            };
            stream
                .set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            let mut writer = stream.try_clone().unwrap();
            let Some(request) = read_request(&mut BufReader::new(stream)) else {
                break;
            };
            assert_eq!(request.header("X-Guard-Token"), Some(TOKEN));
            targets.push(request.target);
            write_response(&mut writer, 200, body, true);
        }
        targets
    })
}

fn respond(stdout: &str, exit_code: i32) -> Route {
    Route::Respond {
        stdout: stdout.to_owned(),
        stderr: String::new(),
        exit_code,
    }
}

#[test]
fn an_approved_qoder_review_lets_the_call_through() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let daemon = serve(
        listener,
        vec![
            REVIEW,
            r#"{"request_id":"req 1","status":"pending"}"#,
            r#"{"request_id":"req 1","status":"resolved","resolution_action":"allow"}"#,
        ],
    );
    let home = qoder_home("bounded-qoder-allow", port);

    let route = route_hook(&qoder_config(&home), PRE_TOOL, soon());

    assert_eq!(route, respond(ALLOW_DOCUMENT, 0));
    assert_eq!(
        daemon.join().unwrap(),
        [
            "/v1/hooks/qoder",
            "/v1/requests/req%201",
            "/v1/requests/req%201"
        ]
    );
}

#[test]
fn a_denied_qoder_review_keeps_its_deny_envelope() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let daemon = serve(
        listener,
        vec![
            REVIEW,
            r#"{"request_id":"req 1","status":"resolved","resolution_action":"deny"}"#,
        ],
    );
    let home = qoder_home("bounded-qoder-deny", port);

    let route = route_hook(&qoder_config(&home), PRE_TOOL, soon());

    assert_eq!(route, respond(REVIEW, 0));
    assert_eq!(daemon.join().unwrap().len(), 2);
}

#[test]
fn a_qoder_review_left_pending_keeps_its_deny() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let home = qoder_home("bounded-qoder-pending", port);
    // The render reserve leaves a 4-second hook a 1-second wait.
    let config = BridgeConfig {
        timeout: Duration::from_secs(4),
        ..qoder_config(&home)
    };
    let pending = r#"{"request_id":"req 1","status":"pending"}"#;
    let daemon = serve(listener, vec![REVIEW, pending]);

    let route = route_hook(&config, PRE_TOOL, Instant::now() + config.timeout);

    assert_eq!(route, respond(REVIEW, 0));
    // Later reads find no daemon, and the wait still ends with the hook.
    assert_eq!(daemon.join().unwrap().len(), 2);
}

#[test]
fn qoder_answers_that_do_not_wait_render_unchanged() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let daemon = serve(listener, vec![r#"{"policy_action":"allow"}"#]);
    let home = qoder_home("bounded-qoder-plain-allow", port);

    let route = route_hook(&qoder_config(&home), PRE_TOOL, soon());

    assert_eq!(
        route,
        respond(
            r#"{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allow"}}"#,
            0
        )
    );
    assert_eq!(daemon.join().unwrap(), ["/v1/hooks/qoder"]);
}