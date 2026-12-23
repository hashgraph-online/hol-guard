use super::*;
use std::io::Write;

fn request() -> Value {
    json!({
        "command": ["synthetic-program", "argument"],
        "environment": {"LANG": "C"},
        "cwd": std::env::current_dir().unwrap(),
        "timeout_seconds": 10,
        "node_virtual_address_space": false,
        "merge_stderr": false,
    })
}

#[test]
fn request_requires_an_explicit_bounded_launch() {
    assert!(decode(&serde_json::to_vec(&request()).unwrap()).is_ok());
    for (name, value) in [
        ("command", json!([])),
        ("command", json!([""])),
        ("command", json!(["program", "bad\u{0}argument"])),
        ("environment", json!({"BAD=KEY": "value"})),
        ("environment", json!({"KEY": "bad\u{0}value"})),
        ("cwd", json!("relative")),
        ("timeout_seconds", json!(0)),
        ("timeout_seconds", json!(86_521)),
        ("timeout_seconds", json!(true)),
        ("node_virtual_address_space", json!("true")),
        ("unexpected", json!(true)),
    ] {
        let mut changed = request();
        changed[name] = value;
        assert!(
            decode(&serde_json::to_vec(&changed).unwrap()).is_err(),
            "{changed}"
        );
    }
}

#[test]
fn windows_staging_grace_is_inside_the_supervision_deadline() {
    let mut value = request();
    value["timeout_seconds"] = json!(86_520);
    assert!(decode(&serde_json::to_vec(&value).unwrap()).is_ok());
}

#[test]
fn terminal_projection_does_not_modify_private_capture() {
    let raw = b"first\r\nsecond\rthird\x1b[31m\xff\t\n";
    let value = stream(raw, false);
    assert_eq!(
        STANDARD.decode(value["base64"].as_str().unwrap()).unwrap(),
        raw
    );
    assert_eq!(
        value["text"],
        "first\nsecond\u{fffd}third\u{fffd}[31m\u{fffd}\t\n"
    );
    assert_eq!(value["truncated"], false);
}

#[test]
fn maximum_replacement_text_fits_the_transport_response_budget() {
    let raw = vec![0xff; OUTPUT_LIMIT];
    let value = json!({
        "schema": "guard-restricted-backend-result.v1",
        "exit_code": 0,
        "timed_out": false,
        "stdout": stream(&raw, true),
        "stderr": stream(&raw, true),
        "write_denied": false,
    });
    assert!(serde_json::to_vec(&value).unwrap().len() < 12 * 1024 * 1024);
    for name in ["stdout", "stderr"] {
        let text = value[name]["text"].as_str().unwrap();
        assert_eq!(
            text.chars().count(),
            OUTPUT_LIMIT + TRUNCATED.chars().count()
        );
        assert!(text.ends_with(TRUNCATED));
    }
}

#[test]
fn stream_draining_retains_only_its_prefix_without_stopping_the_reader() {
    for data in [&b""[..], &b"abc"[..], &b"abcde"[..]] {
        let mut stream = io::Cursor::new(data);
        let retained = data.len().min(3);
        let (bytes, truncated) = drain_bounded(&mut stream, 3).unwrap();
        assert_eq!(bytes, data[..retained]);
        assert_eq!(truncated, data.len() > 3);
        assert_eq!(stream.position(), data.len() as u64);
    }
}

#[test]
fn output_is_bounded_per_stream_without_a_false_truncation_notice() {
    for size in [0, OUTPUT_LIMIT, OUTPUT_LIMIT + 1] {
        let mut file = tempfile::tempfile().unwrap();
        file.write_all(&vec![b'a'; size]).unwrap();
        let (bytes, truncated) = captured(file).unwrap();
        assert_eq!(bytes.len(), size.min(OUTPUT_LIMIT));
        assert_eq!(truncated, size > OUTPUT_LIMIT);
        assert_eq!(
            stream(&bytes, truncated)["text"]
                .as_str()
                .unwrap()
                .ends_with(TRUNCATED),
            truncated
        );
    }
}

#[test]
fn denial_markers_are_detected_in_either_stream_regardless_of_case() {
    for marker in DENIAL_MARKERS {
        for text in [marker.to_ascii_lowercase(), marker.to_ascii_uppercase()] {
            assert!(denies_writes([text.as_bytes(), b""]), "{text}");
            assert!(denies_writes([b"", text.as_bytes()]), "{text}");
        }
    }
}

#[test]
fn denial_markers_match_anywhere_in_a_line() {
    assert!(denies_writes([b"prefix EROFS suffix", b""]));
    assert!(denies_writes([
        b"",
        b"OSError: [Errno 1] Operation not permitted"
    ]));
    // Matching is substring based, so a longer token carrying a marker also matches.
    assert!(denies_writes([b"EPERMISSION", b""]));
}

#[test]
fn ordinary_output_never_reports_a_write_denial() {
    assert!(!denies_writes([b"", b""]));
    assert!(!denies_writes([b"all tests passed", b"ok"]));
    assert!(!denies_writes([
        b"3 passed, 1 skipped",
        b"warning: slow test"
    ]));
}

#[test]
fn refusal_payload_carries_only_the_pinned_reason_code_and_message() {
    let value = unavailable("Invalid native restricted execution request.");
    assert_eq!(
        value["reason_code"],
        "pytest_restricted_sandbox_unavailable"
    );
    assert_eq!(
        value["message"],
        "Invalid native restricted execution request."
    );
    assert_eq!(value.as_object().unwrap().len(), 2);
}
