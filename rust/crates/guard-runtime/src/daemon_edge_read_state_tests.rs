use super::*;

#[test]
fn read_state_route_orders_marks_across_pages_and_keeps_timestamp_ties_stable() {
    let home = tempfile::tempdir().unwrap();
    let home = home.path().canonicalize().unwrap();
    let store = home.join("guard.db");
    let connection = rusqlite::Connection::open(&store).unwrap();
    connection
        .execute_batch(
            "CREATE TABLE guard_review_outbox_events (
                 stream_sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                 payload_hash TEXT NOT NULL DEFAULT ''
             );
             CREATE TABLE guard_request_read_state (request_id TEXT PRIMARY KEY, read_at TEXT NOT NULL);
             INSERT INTO guard_request_read_state VALUES ('a', 't1'), ('b', 't3');
             WITH RECURSIVE positions(i) AS (VALUES(1) UNION ALL SELECT i + 1 FROM positions WHERE i < 5000)
             INSERT INTO guard_request_read_state SELECT printf('padding-%04d', i), 't0' FROM positions;
             INSERT INTO guard_request_read_state VALUES ('c', 't2'), ('d', 't1');",
        )
        .unwrap();
    drop(connection);
    let handshake = json!({
        "schema": super::super::HANDSHAKE_SCHEMA,
        "auth_token": "read-state-test-value",
        "guard_home": home.to_str().unwrap(),
        "store_path": store.to_str().unwrap(),
        "source": "default",
        "busy_timeout_ms": 2000,
    });
    let config = ReadConfig::from_line(&serde_json::to_vec(&handshake).unwrap()).unwrap();
    let reads = NativeReads::new(None);
    let (status, response) = route("/v1/read-state", "", &config, &reads).unwrap();
    assert_eq!(status, 200);

    let mut expected = ["b", "c", "a", "d"]
        .into_iter()
        .map(Value::from)
        .collect::<Vec<_>>();
    expected.extend((1..=5000).map(|i| Value::from(format!("padding-{i:04}"))));
    assert_eq!(response, json!({"ids": expected}));
}
