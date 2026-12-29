use std::io::{Read, Write};
use std::net::TcpListener;
use std::thread;

use serde_json::{json, Value};

use super::*;

/// Serve each canned response to one connection, in order.
fn serve(responses: Vec<Vec<u8>>) -> (String, thread::JoinHandle<Vec<String>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = thread::spawn(move || {
        let mut seen = Vec::new();
        for response in responses {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0_u8; 65_536];
            let read = stream.read(&mut buf).unwrap();
            seen.push(String::from_utf8_lossy(&buf[..read]).into_owned());
            stream.write_all(&response).unwrap();
        }
        seen
    });
    (format!("http://127.0.0.1:{port}"), handle)
}

fn http(status: &str, body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

fn call(request: Value) -> Value {
    let raw = run_command(request.to_string().as_bytes()).unwrap();
    serde_json::from_slice(&raw).unwrap()
}

#[test]
fn a_get_returns_the_decoded_object_and_sends_the_auth_header() {
    let (url, server) = serve(vec![http("200 OK", r#"{"state":"on"}"#)]);
    let answer = call(
        json!({"schema":SCHEMA,"op":"request","daemon_url":url,"auth":"abc",
        "method":"GET","path":"/v1/network/status","timeout_ms":2000}),
    );
    assert_eq!(answer["ok"]["state"], "on");
    let seen = server.join().unwrap();
    assert!(seen[0].starts_with("GET /v1/network/status HTTP/1.1\r\n"));
    assert!(seen[0].contains(&format!("{}: abc", token_header())));
}

#[test]
fn an_http_error_carries_the_code_and_recovery_action() {
    let body = r#"{"error":"authority_missing","recovery":{"action":"repair"}}"#;
    let (url, server) = serve(vec![http("409 Conflict", body)]);
    let answer = call(
        json!({"schema":SCHEMA,"op":"request","daemon_url":url,"auth":"abc",
        "method":"POST","path":"/v1/policy/resolve","body":{},"timeout_ms":2000}),
    );
    assert_eq!(answer["error"], "http");
    assert_eq!(answer["status"], 409);
    assert_eq!(answer["code"], "authority_missing");
    assert_eq!(answer["recovery_action"], "repair");
    server.join().unwrap();
}

#[test]
fn a_truncated_get_retries_once() {
    let short = b"HTTP/1.1 200 OK\r\nContent-Length: 40\r\n\r\n{\"a\":".to_vec();
    let (url, server) = serve(vec![short, http("200 OK", r#"{"a":1}"#)]);
    let answer = call(
        json!({"schema":SCHEMA,"op":"request","daemon_url":url,"auth":"abc",
        "method":"GET","path":"/v1/x","timeout_ms":2000}),
    );
    assert_eq!(answer["ok"]["a"], 1);
    assert_eq!(server.join().unwrap().len(), 2);
}

#[test]
fn a_truncated_post_accepts_a_decodable_partial_body() {
    let short = b"HTTP/1.1 200 OK\r\nContent-Length: 40\r\n\r\n{\"a\":1}".to_vec();
    let (url, server) = serve(vec![short]);
    let answer = call(
        json!({"schema":SCHEMA,"op":"request","daemon_url":url,"auth":"abc",
        "method":"POST","path":"/v1/x","body":{},"timeout_ms":2000}),
    );
    assert_eq!(answer["ok"]["a"], 1);
    server.join().unwrap();
}

#[test]
fn an_oversized_or_non_object_body_is_a_schema_failure() {
    let (url, server) = serve(vec![
        http("200 OK", "[1,2]"),
        http("200 OK", r#"{"a":"xxxxxxxx"}"#),
    ]);
    let list = call(
        json!({"schema":SCHEMA,"op":"request","daemon_url":url,"auth":"a",
        "method":"GET","path":"/v1/x","timeout_ms":2000}),
    );
    assert_eq!(list["error"], "schema");
    let large = call(
        json!({"schema":SCHEMA,"op":"request","daemon_url":url,"auth":"a",
        "method":"GET","path":"/v1/x","timeout_ms":2000,"max_bytes":4}),
    );
    assert_eq!(large["error"], "schema");
    server.join().unwrap();
}

#[test]
fn a_chunked_body_is_decoded() {
    let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\n{\"a\"\r\n3\r\n:1}\r\n0\r\n\r\n".to_vec();
    let (url, server) = serve(vec![raw]);
    let answer = call(
        json!({"schema":SCHEMA,"op":"request","daemon_url":url,"auth":"a",
        "method":"GET","path":"/v1/x","timeout_ms":2000}),
    );
    assert_eq!(answer["ok"]["a"], 1);
    server.join().unwrap();
}

#[test]
fn a_silent_daemon_times_out() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let holder = thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        thread::sleep(Duration::from_millis(600));
        drop(stream);
    });
    let started = Instant::now();
    let answer = call(
        json!({"schema":SCHEMA,"op":"request","daemon_url":format!("http://127.0.0.1:{port}"),
        "auth":"a","method":"GET","path":"/v1/x","timeout_ms":200}),
    );
    assert_eq!(answer["error"], "timeout");
    assert!(started.elapsed() < Duration::from_millis(550));
    holder.join().unwrap();
}

#[test]
fn only_loopback_daemon_urls_are_reached() {
    for url in [
        "http://10.0.0.1:5474",
        "https://127.0.0.1:5474",
        "http://user@127.0.0.1:5474",
        "http://127.0.0.1:5474/v1",
        "http://localhost:5474",
        "http://127.0.0.1:0",
    ] {
        assert!(loopback_authority(url).is_none(), "{url}");
    }
    assert!(loopback_authority("http://127.0.0.1:5474/").is_some());
    assert!(loopback_authority("http://[::1]:5474").is_some());
}

#[test]
fn health_details_needs_a_200_object() {
    let (url, server) = serve(vec![
        http("200 OK", r#"{"pid":7}"#),
        http("401 Unauthorized", r#"{"error":"x"}"#),
    ]);
    let ok = call(
        json!({"schema":SCHEMA,"op":"health_details","daemon_url":url,"auth":"a","timeout_ms":2000}),
    );
    assert_eq!(ok["ok"]["pid"], 7);
    let denied = call(
        json!({"schema":SCHEMA,"op":"health_details","daemon_url":url,"auth":"a","timeout_ms":2000}),
    );
    assert_eq!(denied["none"], true);
    server.join().unwrap();
}

#[test]
fn dashboard_capabilities_reads_with_the_refreshed_session() {
    let field = format!("dashboard_session_{}", "token");
    let init = json!({ field: "refreshed-session" }).to_string();
    let (url, server) = serve(vec![
        http("200 OK", &init),
        http("200 OK", r#"{"surfaces":[]}"#),
    ]);
    let answer = call(
        json!({"schema":SCHEMA,"op":"dashboard_capabilities","daemon_url":url,
        "auth":"a","timeout_ms":2000}),
    );
    assert_eq!(answer["ok"]["surfaces"], json!([]));
    let seen = server.join().unwrap();
    assert!(seen[0].starts_with("POST /v1/initialize "));
    assert!(seen[1].contains("X-Guard-Dashboard-Session: refreshed-session"));
}

#[test]
fn a_conditional_get_reports_not_modified_and_the_etag() {
    let raw = b"HTTP/1.1 304 Not Modified\r\nETag: \"v7\"\r\nContent-Length: 0\r\n\r\n".to_vec();
    let fresh = b"HTTP/1.1 200 OK\r\nETag: \"v8\"\r\nContent-Length: 7\r\n\r\n{\"a\":1}".to_vec();
    let (url, server) = serve(vec![raw, fresh]);
    let request = json!({"schema":SCHEMA,"op":"request","daemon_url":url,"auth":"a",
        "method":"GET","path":"/v2/x","timeout_ms":2000,"if_none_match":"\"v7\""});
    let unchanged = call(request.clone());
    assert_eq!(unchanged["not_modified"], true);
    assert_eq!(unchanged["etag"], "\"v7\"");
    let fresh = call(request);
    assert_eq!(fresh["etag"], "\"v8\"");
    assert_eq!(fresh["size"], 7);
    assert!(server.join().unwrap()[0].contains("If-None-Match: \"v7\""));
}

// The strict inspection client waits for a clean peer EOF. Read the entire
// small synthetic request before closing so an unread body cannot reset it.
fn read_inspection_request(stream: &mut TcpStream) -> String {
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut raw = Vec::new();
    let mut chunk = [0_u8; 4096];
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        assert!(
            !remaining.is_zero(),
            "synthetic inspection request timed out"
        );
        stream.set_read_timeout(Some(remaining)).unwrap();
        let count = stream.read(&mut chunk).unwrap();
        assert!(count > 0, "synthetic inspection request ended early");
        raw.extend_from_slice(&chunk[..count]);
        assert!(
            raw.len() <= 65_536,
            "synthetic inspection request exceeded fixture cap"
        );
        if let Some(end) = raw.windows(4).position(|window| window == b"\r\n\r\n") {
            let head = std::str::from_utf8(&raw[..end]).unwrap();
            let length = head
                .split("\r\n")
                .skip(1)
                .find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    name.eq_ignore_ascii_case("Content-Length")
                        .then(|| value.trim().parse::<usize>().unwrap())
                })
                .expect("inspection includes Content-Length");
            let total = end + 4 + length;
            assert!(total <= 65_536 && raw.len() <= total);
            if raw.len() == total {
                return String::from_utf8(raw).unwrap();
            }
        }
    }
}

fn serve_inspection(responses: Vec<Vec<u8>>) -> (String, thread::JoinHandle<Vec<String>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = thread::spawn(move || {
        let mut seen = Vec::new();
        for response in responses {
            let (mut stream, _) = listener.accept().unwrap();
            seen.push(read_inspection_request(&mut stream));
            stream
                .set_write_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            stream.write_all(&response).unwrap();
            stream.shutdown(Shutdown::Write).unwrap();
        }
        seen
    });
    (format!("http://127.0.0.1:{port}"), handle)
}

fn inspection_fixture(status: &str, floor: &str, command: &str) -> Value {
    json!({"schema_version":2,"status":status,"command":command,
        "minimum_action":floor,"classification":{"matched":status=="review","explicitly_benign":false,
        "action_class":null,"reason":"synthetic","normalized_command":command,"wrapper_chain":[]},
        "risk_classes":[],"signals":[],"extensions":[],"rules":[],"trace":[],"controlling_rule_id":null,
        "command_model":{},"policy_evaluation":"not_run","side_effects":"none"})
}

fn inspect_request(url: &str, limit: usize) -> Value {
    json!({"schema":SCHEMA,"op":"request","daemon_url":url,"auth":"synthetic",
        "method":"POST","path":"/v1/extension-controls/inspect","body":{"command":"echo synthetic"},
        "timeout_ms":2000,"max_bytes":limit})
}

fn assert_uncertain(answer: Value) {
    assert_eq!(answer["error"], "inspection_result_unavailable");
    assert!(answer.get("ok").is_none());
    assert!(answer["status"].is_null());
}

#[test]
fn inspection_uncertainty_after_write_is_distinct_and_never_accepts_truncated_body() {
    let complete = inspection_fixture("review", "review", "echo synthetic");
    let responses = vec![
        Vec::new(),
        b"HTTP/1.1 200 OK\r\nContent-Length: 40\r\n\r\n{\"a\":1}".to_vec(),
        http("200 OK", "[1,2]"),
        http("200 OK", r#"{"a":"xxxxxxxx"}"#),
        b"HTTP/1.1 200 OK\r\n\r\n{\"a\":1}".to_vec(),
        b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nContent-Length: 7\r\n\r\n{\"a\":1}".to_vec(),
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n7\r\n{\"a\":1}\r\n0\r\n".to_vec(),
        b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\n{\"a\":1}extra".to_vec(),
        http("200 OK", &complete.to_string()),
    ];
    let (url, server) = serve_inspection(responses);
    for limit in [1024, 1024, 1024, 4, 1024, 1024, 1024, 1024] {
        assert_uncertain(call(inspect_request(&url, limit)));
    }
    assert_eq!(call(inspect_request(&url, 1024))["ok"], complete);
    let seen = server.join().unwrap();
    assert_eq!(seen.len(), 9);
    assert!(seen
        .iter()
        .all(|request| request.starts_with("POST /v1/extension-controls/inspect HTTP/1.1")));
}

#[test]
fn inspection_only_recognizes_explicit_predelivery_or_terminal_http_and_bound_cold_readiness() {
    let mut cold = inspection_fixture("native_unavailable", "review", "echo synthetic");
    let malformed_cold = cold.clone();
    cold["readiness"] = json!({"state":"unavailable","reason_code":"native_review_unavailable",
        "verdict":"not_evaluated","safe_verdict":false,"recovery_commands":["hol-guard daemon status","hol-guard daemon repair"]});
    let responses = vec![
        http("502 Bad Gateway", "[]"),
        http("500 Internal Server Error", r#"{"error":"unexpected"}"#),
        http("400 Bad Request", r#"{"error":"invalid_arguments"}"#),
        http("404 Not Found", ""),
        http(
            "404 Not Found",
            r#"{"error":"inspection_pre_dispatch_unavailable"}"#,
        ),
        http("503 Service Unavailable", r#"{"error":"unexpected"}"#),
        http(
            "502 Bad Gateway",
            r#"{"error":"inspection_result_unavailable","unexpected":true}"#,
        ),
        http("200 OK", "{}"),
        http(
            "401 Unauthorized",
            r#"{"error":"unexpected","error":"unauthorized"}"#,
        ),
        http(
            "200 OK",
            &cold.to_string().replace(
                r#""state":"unavailable""#,
                r#""state":"failed","state":"unavailable""#,
            ),
        ),
        http("200 OK", &malformed_cold.to_string()),
        http(
            "200 OK",
            &inspection_fixture("review", "review", "other command").to_string(),
        ),
        http("200 OK", &cold.to_string()),
        http(
            "502 Bad Gateway",
            r#"{"error":"inspection_terminal_rejected"}"#,
        ),
        http(
            "502 Bad Gateway",
            r#"{"error":"inspection_result_unavailable"}"#,
        ),
        http("401 Unauthorized", r#"{"error":"unauthorized"}"#),
        http("403 Forbidden", r#"{"error":"forbidden_origin"}"#),
        http("503 Service Unavailable", "daemon overload\n"),
        http(
            "503 Service Unavailable",
            r#"{"error":"inspection_pre_dispatch_unavailable"}"#,
        ),
        http("400 Bad Request", r#"{"error":"invalid_cwd"}"#),
        http("400 Bad Request", r#"{"error":"invalid_home_dir"}"#),
        http(
            "400 Bad Request",
            r#"{"error":"invalid_inspection_command"}"#,
        ),
    ];
    let (url, server) = serve_inspection(responses);
    for _ in 0..12 {
        assert_uncertain(call(inspect_request(&url, 1024)));
    }
    assert_eq!(call(inspect_request(&url, 1024))["ok"], cold);
    for (status, code) in [
        (502, Some("inspection_terminal_rejected")),
        (502, Some("inspection_result_unavailable")),
        (401, Some("unauthorized")),
        (403, Some("forbidden_origin")),
        (503, None),
        (503, Some("inspection_pre_dispatch_unavailable")),
        (400, Some("invalid_cwd")),
        (400, Some("invalid_home_dir")),
        (400, Some("invalid_inspection_command")),
    ] {
        let answer = call(inspect_request(&url, 1024));
        assert_eq!(answer["error"], "http");
        assert_eq!(answer["status"], status);
        assert_eq!(answer["code"].as_str(), code);
    }
    assert_eq!(server.join().unwrap().len(), 22);
}

#[test]
fn inspection_connect_failure_remains_pre_delivery_but_silent_reply_is_uncertain() {
    let unavailable = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = unavailable.local_addr().unwrap().port();
    drop(unavailable);
    let request = |port, timeout| {
        json!({"schema":SCHEMA,"op":"request","daemon_url":format!("http://127.0.0.1:{port}"),
        "auth":"synthetic","method":"POST","path":"/v1/extension-controls/inspect","body":{},"timeout_ms":timeout})
    };
    assert_eq!(call(request(port, 2000))["error"], "transport");

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let holder = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        assert!(read_inspection_request(&mut stream)
            .starts_with("POST /v1/extension-controls/inspect HTTP/1.1"));
        thread::sleep(Duration::from_millis(600));
    });
    let answer = call(request(port, 200));
    assert_eq!(answer["error"], "inspection_result_unavailable");
    holder.join().unwrap();
}
