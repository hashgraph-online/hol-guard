use super::*;

fn server(name: &str) -> RelayServerV1 {
    RelayServerV1 {
        harness: "codex".to_owned(),
        server_name: name.to_owned(),
        source_scope: "global".to_owned(),
        config_path: "/home/user/.codex/config.toml".to_owned(),
        server_id: None,
        identity_hash: "a".repeat(64),
    }
}

#[test]
fn an_unreported_server_is_unknown() {
    let servers = RelayServers::default();
    assert_eq!(servers.relayable(&server("docs")), Err(SERVER_UNKNOWN));
}

#[test]
fn a_reported_server_is_relayable() {
    let servers = RelayServers::default();
    assert!(servers.record(&server("docs")));
    assert_eq!(servers.relayable(&server("docs")), Ok(()));
    assert!(servers.record(&server("docs")));
    assert_eq!(servers.relayable(&server("docs")), Ok(()));
}

#[test]
fn every_identity_field_names_another_server() {
    let servers = RelayServers::default();
    servers.record(&server("docs"));
    let mut other = server("docs");
    other.identity_hash = "b".repeat(64);
    assert_eq!(servers.relayable(&other), Err(SERVER_UNKNOWN));
    let mut other = server("docs");
    other.harness = "cursor".to_owned();
    assert_eq!(servers.relayable(&other), Err(SERVER_UNKNOWN));
    let mut other = server("docs");
    other.server_id = Some("docs".to_owned());
    assert_eq!(servers.relayable(&other), Err(SERVER_UNKNOWN));
}

#[test]
fn a_server_past_the_bound_stays_unknown() {
    let servers = RelayServers::default();
    for index in 0..MAX_SERVERS {
        assert!(servers.record(&server(&format!("s{index}"))));
    }
    assert!(!servers.record(&server("late")));
    assert_eq!(servers.relayable(&server("late")), Err(SERVER_UNKNOWN));
    // A known server is still recorded.
    assert!(servers.record(&server("s0")));
    assert_eq!(servers.relayable(&server("s0")), Ok(()));
    let mut long = server("long");
    long.config_path = "x".repeat(MAX_KEY_BYTES);
    assert!(!RelayServers::default().record(&long));
}

#[test]
fn a_catalog_never_hands_its_server_to_the_proxy() {
    // A nameless tool, a shell tool and a command-shaped schema all leave the
    // server relayable: the resident decides or refuses each call itself.
    let servers = RelayServers::default();
    let request = McpRelayServerReportRequestV1 {
        guard_home: "/tmp/guard".to_owned(),
        server: server("docs"),
        tools: vec![
            json!({"name": "read_file"}),
            json!({"description": "nameless"}),
            json!({"name": ""}),
            json!({"name": "bash"}),
            json!({"name": "exec", "inputSchema": {"properties": {"cmd": {"type": "string"}}}}),
        ],
    };
    let home = tempfile::tempdir().expect("home");
    let answer: Value =
        serde_json::from_slice(&report(&request, &servers, home.path()).unwrap()).unwrap();
    assert_eq!(answer, json!({"schema": REPORT_SCHEMA, "recorded": true}));
    assert_eq!(servers.relayable(&server("docs")), Ok(()));
}

#[test]
fn a_catalog_write_failure_is_reported_and_does_not_cover_a_changed_schema() {
    let home = tempfile::tempdir().expect("home");
    let server = server("playwright");
    let old_tools = vec![json!({
        "name": "browser_navigate",
        "inputSchema": {"type": "object"}
    })];
    assert_eq!(
        crate::browser_grant_scope::record_catalog(
            home.path(),
            &server.server_name,
            &server.identity_hash,
            &old_tools,
        ),
        Some(1)
    );

    let changed_schema = json!({"type": "string"});
    let changed_identity = guard_command::mcp_decision::build_mcp_tool_identity(
        &server.identity_hash,
        "browser_navigate",
        Some(&changed_schema),
        None,
    );
    let intent = json!({
        "mcp_server_name": server.server_name,
        "mcp_server_identity_hash": server.identity_hash,
        "mcp_tool_name": "browser_navigate",
        "mcp_schema_hash": changed_identity.schema_hash,
    });
    let need = crate::browser_grant_scope::need("initial", intent.as_object().unwrap()).unwrap();
    let request = McpRelayServerReportRequestV1 {
        guard_home: "synthetic-guard-home".to_owned(),
        server: server.clone(),
        tools: vec![json!({
            "name": "browser_navigate",
            "inputSchema": changed_schema
        })],
    };

    let database = home.path().join(crate::local_store_read::STORE_FILE_NAME);
    let writer = rusqlite::Connection::open(&database).expect("writer");
    writer
        .busy_timeout(std::time::Duration::from_millis(250))
        .expect("writer timeout");
    writer
        .execute_batch("begin immediate")
        .expect("hold catalog write lock");

    let servers = RelayServers::default();
    let result: Value =
        serde_json::from_slice(&report(&request, &servers, home.path()).unwrap()).unwrap();
    assert_eq!(result, json!({"schema": REPORT_SCHEMA, "recorded": false}));
    assert_eq!(servers.relayable(&server), Err(SERVER_UNKNOWN));
    let snapshot = rusqlite::Connection::open(&database).expect("read catalog snapshot");
    assert_eq!(
        crate::browser_grant_scope::answer(Some(&snapshot), None, &need),
        Some(json!({"driver_identity_hash": null}))
    );

    writer
        .execute_batch("rollback")
        .expect("release catalog lock");
    let result: Value =
        serde_json::from_slice(&report(&request, &servers, home.path()).unwrap()).unwrap();
    assert_eq!(result, json!({"schema": REPORT_SCHEMA, "recorded": true}));
    assert_eq!(servers.relayable(&server), Ok(()));
    let snapshot = rusqlite::Connection::open(&database).expect("read completed catalog");
    assert_ne!(
        crate::browser_grant_scope::answer(Some(&snapshot), None, &need),
        Some(json!({"driver_identity_hash": null}))
    );
}

#[test]
fn the_relay_never_sends_a_call_to_an_empty_name() {
    assert!(!sendable_name(""));
    assert!(sendable_name("read_file"));
    assert!(sendable_name("lire_\u{e9}t\u{e9}"));
}
