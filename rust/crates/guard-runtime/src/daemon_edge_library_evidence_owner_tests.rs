use super::*;
use std::io::{self, Read, Write};
use std::net::TcpStream;

use crate::resident_transport::ResidentStream;

struct LostReply(TcpStream);

impl Read for LostReply {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.0.read(buffer)
    }
}

impl Write for LostReply {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        if buffer.starts_with(crate::RESPONSE_MAGIC) {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        self.0.write(buffer)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

impl ResidentStream for LostReply {
    fn set_resident_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.0.set_read_timeout(timeout)
    }

    fn set_resident_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.0.set_write_timeout(timeout)
    }

    fn set_resident_nonblocking(&self, nonblocking: bool) -> io::Result<()> {
        self.0.set_nonblocking(nonblocking)
    }
}

#[test]
fn the_existing_native_writer_persists_one_post_tool_activity() {
    exercise_owner(false, false);
}

#[test]
fn a_native_owner_receives_receipt_then_activity_even_if_the_library_retires() {
    exercise_owner(true, false);
}

#[test]
fn evidence_drains_once_without_library_fallback_when_the_reply_is_lost() {
    exercise_owner(false, true);
}

fn exercise_owner(split: bool, lose_reply: bool) {
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::thread;

    use crate::guard_store_cmd_vectors_tests::{build_database, dump};
    use crate::hook_evidence_writer_op::evaluate_hook_evidence_writer_request;
    use crate::resident_state::{
        ensure_private_directory, publish_state, runtime_digest, state_scope,
    };
    use crate::resident_transport::{
        admit_connection, drain_resident_workers, start_resident_workers,
    };

    let temporary = tempfile::tempdir().unwrap();
    let home = temporary.path().canonicalize().unwrap();
    let state = ensure_private_directory(&home.join("native-runtime"), true).unwrap();
    let vectors: Value = serde_json::from_str(include_str!(
        "../testdata/guard_store/command_activity_vectors.json"
    ))
    .unwrap();
    let scenario = vectors["scenarios"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["name"] == "record_basic")
        .unwrap();
    let database = home.join("guard.db");
    build_database(&database, &vectors, scenario);
    // The split submission writes a real receipt before the activity.
    // Activity vectors alone leave that write retrying against a missing table.
    let receipts: Value = serde_json::from_str(include_str!(
        "../testdata/guard_store/native_receipt_vectors.json"
    ))
    .unwrap();
    {
        let connection = rusqlite::Connection::open(&database).unwrap();
        for statement in receipts["schema_sql"].as_array().unwrap() {
            connection
                .execute_batch(statement.as_str().unwrap())
                .unwrap();
        }
    }

    let digest = runtime_digest().unwrap();
    let scope = state_scope(&state, &digest).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let token = Arc::new([21; crate::AUTH_TOKEN_BYTES]);
    publish_state(
        &scope,
        1,
        std::process::id(),
        &digest,
        "loopback",
        listener.local_addr().unwrap().to_string(),
        token.as_slice(),
    )
    .unwrap();
    let (library, _requests) = super::super::tests::library();
    let closing = Arc::clone(&library);
    let owner_home = home.clone();
    let resident = thread::spawn(move || {
        for index in 0..if split { 2 } else { 1 } {
            let deadline = Instant::now() + Duration::from_secs(30);
            let stream = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(error)
                        if error.kind() == std::io::ErrorKind::WouldBlock
                            && Instant::now() < deadline =>
                    {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(error) => panic!("test resident accept {index} failed: {error}"),
                }
            };
            stream.set_nonblocking(false).unwrap();
            let admission = start_resident_workers(Arc::clone(&token), None);
            if split && index == 0 {
                closing.pending.lock().unwrap().take();
            }
            let stream: Box<dyn ResidentStream> = if lose_reply {
                Box::new(LostReply(stream))
            } else {
                Box::new(stream)
            };
            admit_connection(&admission, stream).unwrap();
            drain_resident_workers(admission);
            if split {
                let stats = crate::hook_evidence_writer_op::health_stats(&owner_home);
                assert_eq!(stats["receipt_accepted"], 1, "{stats}");
                assert_eq!(stats["accepted"], index + 1, "{stats}");
            }
        }
    });

    // Debug serialization of a full frame can exhaust the transport deadline.
    // Keep the same boundary crossing and real wire timeout at both sizes.
    let limit = if cfg!(debug_assertions) {
        64 * 1024
    } else {
        MAX_REQUEST_BYTES
    };
    let effect = if split {
        json!({"method":"submit_post_tool_edge_evidence", "fields":{
            "receipt":crate::hook_evidence_writer_op::tests::valid_receipt(),
            "harness":"claude-code", "discovery_recorded":true,
            "payload":{"tool_name":"Bash","tool_input":{"command":"pwd"},
                "padding":["x".repeat(limit / 2), "x".repeat(limit / 2 - 850)]},
        }})
    } else {
        json!({"method": "submit_post_tool_activity", "fields": {
            "harness": "claude-code",
            "event": "PostToolUseFailure",
            "payload": {"tool_name": "Bash", "tool_input": {"command": "pwd"}},
        }})
    };
    let call = crate::daemon_edge::library::call_body("hook.dispatch_evidence", &effect).unwrap();
    let guard_home = home.to_str().unwrap();
    let mut writer = Writer::new(guard_home, "guard");
    writer.request_limit = limit;
    super::super::dispatch_call(&mut writer, call, WRITER_TIMEOUT, |call| {
        let _ = super::super::library_call(&library, guard_home, call, WRITER_TIMEOUT);
    });
    resident.join().unwrap();

    let mut request = HookEvidenceWriterRequestV1 {
        schema: HOOK_EVIDENCE_WRITER_REQUEST_SCHEMA.to_owned(),
        request_id: "check-transport".to_owned(),
        guard_home: home.to_str().unwrap().to_owned(),
        source: "guard".to_owned(),
        store_fatal_ack: None,
        action: HookEvidenceWriterActionV1::Stats,
    };
    let stats = evaluate_hook_evidence_writer_request(&request).unwrap();
    request.action = HookEvidenceWriterActionV1::Stop {
        timeout_seconds: 5.0,
    };
    let stopped = evaluate_hook_evidence_writer_request(&request).unwrap();
    assert_eq!(library.next_id.load(Ordering::Relaxed), 1);
    assert_eq!(
        crate::strict_json_value(&stats).unwrap()["payload"]["accepted"],
        if split { 2 } else { 1 }
    );
    assert_eq!(
        crate::strict_json_value(&stopped).unwrap()["payload"]["drained"],
        true
    );
    let connection = rusqlite::Connection::open(database).unwrap();
    let persisted: i64 = connection
        .query_row(
            "select count(*) from native_hook_decision_receipts",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(persisted, i64::from(split));
    let rows = dump(&connection, "command_activity", "activity_id");
    assert_eq!(rows.as_array().unwrap().len(), 1);
    if !split {
        assert_eq!(rows[0]["hook_phase"], "post_failure");
    }
}
