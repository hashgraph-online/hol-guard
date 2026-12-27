//! A daemon that takes Grok's hook and never answers.

use std::net::TcpListener;
use std::time::{Duration, Instant};

use super::*;
use crate::claude_hook_bridge_fixture::{write_private, GuardHome};

const PRE_TOOL: &[u8] = br#"{"hook_event_name":"PreToolUse","tool_name":"Bash"}"#;

#[test]
fn a_stalled_daemon_stops_the_call_before_the_deadline_passes() {
    let home = GuardHome::new("grok-stalled");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    write_private(
        &home.state_path,
        &serde_json::json!({"host": "127.0.0.1", "port": port}).to_string(),
    );
    write_private(&home.home.join(TOKEN_FILE), "grok-stalled-fixture-value");
    // The system accepts the connection, and nothing ever reads from it.
    let started = Instant::now();
    let client = Client {
        guard_home: home.home.clone(),
        timeout_seconds: 2.0,
        invocation: Invocation {
            home: "/users/me".to_owned(),
            workspace: None,
        },
        deadline: started + Duration::from_secs(2),
    };
    let route = client.route(PRE_TOOL);
    let took = started.elapsed();
    drop(listener);
    let Route::Respond { stdout, .. } = route;
    let answer: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(answer["decision"], "deny", "{stdout}");
    assert!(took >= Duration::from_millis(500), "never waited: {took:?}");
    assert!(took < Duration::from_secs(5), "{took:?}");
}
