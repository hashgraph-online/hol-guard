use super::super::ReadConfig;
use super::*;
use crate::guard_store_approval_reads::tests::{expected, normalized, seed};
use crate::guard_store_cmd_vectors_tests::temp_home;

const LOCAL: Option<std::net::SocketAddr> = Some(std::net::SocketAddr::V4(
    std::net::SocketAddrV4::new(std::net::Ipv4Addr::LOCALHOST, 5474),
));
const VECTORS: &str = include_str!("../testdata/guard_store/approval_page_read_vectors.json");

struct Store {
    config: ReadConfig,
    reads: NativeReads,
    vectors: Value,
    scenario: Value,
}

/// A store seeded with one recorded page scenario.
fn store(name: &str) -> Store {
    let vectors: Value = serde_json::from_str(VECTORS).unwrap();
    let scenario = vectors["scenarios"]
        .as_array()
        .unwrap()
        .iter()
        .find(|scenario| scenario["name"] == name)
        .unwrap()
        .clone();
    let home = temp_home(&format!("edge-requests-{name}"));
    seed(&home.join("guard.db"), &vectors, &scenario);
    let handshake = json!({
        "schema": super::super::HANDSHAKE_SCHEMA,
        "auth_token": "requests-test-secret",
        "guard_home": home.to_str().unwrap(),
        "store_path": home.join("guard.db").to_str().unwrap(),
        "source": vectors["source"],
        "busy_timeout_ms": 2000,
        "cwd": "/",
    });
    Store {
        config: ReadConfig::from_line(&serde_json::to_vec(&handshake).unwrap()).unwrap(),
        reads: NativeReads::new(None),
        vectors,
        scenario,
    }
}

fn query_for(args: &Value) -> String {
    let mut fields = vec![format!("limit={}", args["limit"])];
    fields.push(format!(
        "status={}",
        args["status"].as_str().unwrap_or("all")
    ));
    fields.join("&")
}

#[test]
fn rejects_options_as_the_native_handler_rejects_them() {
    let store = store("page_empty");
    for (query, error) in [
        ("limit=0", "invalid_limit"),
        ("limit=abc", "invalid_limit"),
        ("status=open", "invalid_status"),
    ] {
        assert_eq!(
            list(query, false, &store.config, &store.reads),
            Some((400, json!({"error": error}), false)),
            "{query}"
        );
    }
}

#[test]
fn a_cursor_no_page_names_asks_for_a_refresh() {
    let store = store("page_empty");
    for cursor in ["abc", "native-business-v1:x:0", "e30", "%%%"] {
        let (status, body, no_store) = list(
            &format!("cursor={cursor}"),
            true,
            &store.config,
            &store.reads,
        )
        .unwrap();
        assert_eq!((status, no_store), (400, false), "{cursor}");
        assert_eq!(body["recovery"]["code"], "refresh_queue");
    }
}

#[test]
fn store_cursors_name_their_page_marker() {
    // {"last_seen_at":"t","request_id":"r"}
    let cursor = "eyJsYXN0X3NlZW5fYXQiOiJ0IiwicmVxdWVzdF9pZCI6InIifQ";
    assert_eq!(page_marker(cursor), Some(json!(["t", "r"])));
    assert_eq!(page_marker(&format!("{cursor}==")), Some(json!(["t", "r"])));
    assert_eq!(page_marker("e30"), None);
    assert_eq!(page_marker("a"), None);
}

#[test]
fn hosted_pages_match_the_recorded_store_pages() {
    for name in ["page_mixed", "page_chain", "page_browser", "page_empty"] {
        let store = store(name);
        let long_string = store.vectors["long_string"].as_u64().unwrap() as usize;
        let call = &store.scenario["calls"][0];
        let (status, body, no_store) =
            list(&query_for(&call["args"]), true, &store.config, &store.reads).unwrap();
        assert_eq!((status, no_store), (200, true), "{name}");
        assert_eq!(
            Ok(normalized(body, long_string)),
            expected(call, long_string),
            "{name}"
        );
    }
}

#[test]
fn other_harnesses_skip_the_native_queue() {
    let store = store("page_empty");
    let (status, body, no_store) =
        list("harness=codex", false, &store.config, &store.reads).unwrap();
    assert_eq!((status, no_store), (200, true));
    assert!(body.get("native_business_queue_checked").is_none());
    assert_eq!(body["items"], json!([]));
}

/// Store reads run on the edge connection worker, not the test runner's much
/// larger default stack. Keep the populated-page path on that actual budget.
#[test]
fn populated_pages_fit_the_connection_worker_stack() {
    let store = store("page_mixed");
    std::thread::Builder::new()
        .name("edge-page-stack-regression".into())
        .stack_size(super::super::super::CONNECTION_THREAD_STACK)
        .spawn(move || {
            let call = &store.scenario["calls"][0];
            let (status, body, no_store) =
                list(&query_for(&call["args"]), true, &store.config, &store.reads)
                    .expect("native page response");
            assert_eq!((status, no_store), (200, true));
            let long_string = store.vectors["long_string"].as_u64().unwrap() as usize;
            assert_eq!(
                Ok(normalized(body, long_string)),
                expected(call, long_string)
            );
        })
        .unwrap()
        .join()
        .unwrap();
}

#[test]
fn reads_a_recorded_resume_and_leaves_seeding_to_the_daemon() {
    let store = store("page_mixed");
    let (_, page, _) = list("", true, &store.config, &store.reads).unwrap();
    let request_id = page["items"][0]["request_id"].as_str().unwrap().to_owned();
    assert_eq!(resume(&request_id, &store.config, &store.reads), None);
    assert_eq!(
        resume("missing", &store.config, &store.reads),
        Some((404, json!({"error": "not_found"})))
    );
    let home = store.config.guard_home.clone();
    rusqlite::Connection::open(std::path::Path::new(&home).join("guard.db"))
        .unwrap()
        .execute(
            "insert into guard_request_resumes (request_id, harness, strategy, status,
                 created_at, updated_at)
             values (?1, 'codex', 'manual-only', 'skipped', 't1', 't2')",
            [&request_id],
        )
        .unwrap();
    let (status, body) = resume(&request_id, &store.config, &store.reads).unwrap();
    assert_eq!(status, 200);
    assert_eq!(body["request_id"], json!(request_id));
    assert_eq!(body["strategy"], "manual-only");
    assert_eq!(
        Some(body),
        store.reads.store_call(
            &store.config,
            "get_request_resume",
            json!({"request_id": request_id}),
        )
    );
}

#[test]
fn hosted_details_drop_the_private_queue_hint() {
    let store = store("page_mixed");
    let (_, page, _) = list("", true, &store.config, &store.reads).unwrap();
    let request_id = page["items"][0]["request_id"].as_str().unwrap().to_owned();
    let (status, body, no_store) =
        detail(&request_id, "", true, LOCAL, &store.config, &store.reads).unwrap();
    assert_eq!(status, 200);
    assert!(!no_store);
    assert_eq!(body["request_id"], json!(request_id));
    assert!(body.get("extension_allow_hint").is_none());
}

#[test]
fn a_local_detail_without_a_resident_view_drops_the_hint_and_waits_go_to_the_daemon() {
    let store = store("page_mixed");
    let (_, page, _) = list("", true, &store.config, &store.reads).unwrap();
    let request_id = page["items"][0]["request_id"].as_str().unwrap().to_owned();
    let (status, body, _) =
        detail(&request_id, "", false, LOCAL, &store.config, &store.reads).unwrap();
    assert_eq!(status, 200);
    assert!(body.get("extension_allow_hint").is_none());
    assert!(body.get("extension_recommendation").is_none());
    assert_eq!(
        detail(
            &request_id,
            "wait_ms=10",
            true,
            LOCAL,
            &store.config,
            &store.reads
        ),
        None
    );
}

#[test]
fn a_hosted_unknown_id_gets_the_local_queue_link() {
    let store = store("page_mixed");
    let (status, body, no_store) =
        detail("missing", "", true, LOCAL, &store.config, &store.reads).unwrap();
    assert_eq!((status, no_store), (404, false));
    assert_eq!(body["error"], "not_found");
    assert_eq!(body["recovery"]["code"], "request_unknown");
    assert_eq!(
        body["recovery"]["queue_url"],
        "http://127.0.0.1:5474/#/inbox"
    );
}

#[test]
fn a_local_id_no_snapshot_could_name_is_not_found() {
    let store = store("page_mixed");
    let (status, body, _) =
        detail("bad id!", "", false, LOCAL, &store.config, &store.reads).unwrap();
    assert_eq!(status, 404);
    assert_eq!(body["recovery"]["code"], "request_unknown");
}

#[test]
fn rows_the_daemon_may_offer_a_grant_on_go_to_the_daemon() {
    let offer = |row: Value| may_carry_grant_offer(row.as_object().unwrap());
    assert!(offer(json!({"browser_intent": {}})));
    assert!(offer(
        json!({"scanner_evidence": [1, {"source": "trusted_local_tool"}]})
    ));
    assert!(!offer(json!({"browser_intent": null})));
    assert!(!offer(
        json!({"browser_intent": "x", "scanner_evidence": {"source": "trusted_local_tool"}})
    ));
    assert!(!offer(json!({"scanner_evidence": [{"source": "other"}]})));
}

/// A standalone edge is the daemon, so a read it leaves unanswered ends on
/// the replay `404`. The Codex hook bridge polls `?wait_ms=`, and a `404`
/// there kept every approved command waiting until the hook timed out.
#[test]
fn a_standalone_edge_answers_held_reads_itself() {
    let store = store("page_mixed");
    let (_, page, _) = list("", true, &store.config, &store.reads).unwrap();
    let request_id = page["items"][0]["request_id"].as_str().unwrap().to_owned();
    assert_eq!(
        detail(
            &request_id,
            "wait_ms=1000",
            false,
            LOCAL,
            &store.config,
            &store.reads
        ),
        None
    );
    store.reads.mark_standalone();
    for hosted in [false, true] {
        let (status, body, _) = detail(
            &request_id,
            "wait_ms=1000",
            hosted,
            LOCAL,
            &store.config,
            &store.reads,
        )
        .unwrap();
        assert_eq!(status, 200, "hosted={hosted}");
        assert_eq!(body["request_id"], json!(request_id));
        assert!(body.get("status").is_some_and(Value::is_string));
        assert!(body.get("extension_allow_hint").is_none());
    }
}

const OFFERING_INTENT: &str = r#"{"version":1,"intent":"browser.navigation",
"operation":"navigate","target_origin":"https://shop.example.test",
"target_domain":"shop.example.test","mcp_server_name":"playwright",
"mcp_server_identity_hash":"a1b2c3","risk_categories":["browser_navigation"]}"#;

#[test]
fn a_standalone_edge_answers_rows_the_daemon_would_offer_a_grant_on() {
    let store = store("page_mixed");
    let (_, page, _) = list("", true, &store.config, &store.reads).unwrap();
    let request_id = page["items"][0]["request_id"].as_str().unwrap().to_owned();
    rusqlite::Connection::open(store.config.guard_home().join("guard.db"))
        .unwrap()
        .execute(
            "UPDATE approval_requests SET browser_intent_json = ?1 WHERE request_id = ?2",
            rusqlite::params![OFFERING_INTENT, request_id],
        )
        .unwrap();
    assert_eq!(
        detail(&request_id, "", false, LOCAL, &store.config, &store.reads),
        None
    );
    store.reads.mark_standalone();
    let (status, body, _) =
        detail(&request_id, "", false, LOCAL, &store.config, &store.reads).unwrap();
    assert_eq!(status, 200);
    assert_eq!(body["request_id"], json!(request_id));
    assert_eq!(body["temporary_mcp_approval"]["eligible"], json!(true));
    assert_eq!(
        body["browser_site_deny"]["site"],
        json!("https://shop.example.test")
    );
    // The list the dashboard refreshes from offers the same choices.
    let (_, page, _) = list("", true, &store.config, &store.reads).unwrap();
    let rows = page["items"].as_array().unwrap();
    let row = rows.iter().find(|row| row["request_id"] == request_id);
    assert_eq!(
        row.unwrap()["temporary_mcp_approval"],
        body["temporary_mcp_approval"]
    );
}

#[test]
fn a_standalone_edge_answers_rows_with_a_connector_setup_hint() {
    let store = store("page_mixed");
    let (_, page, _) = list("", true, &store.config, &store.reads).unwrap();
    let request_id = page["items"][0]["request_id"].as_str().unwrap().to_owned();
    let hint = json!({"schema": "guard.connector-setup-hint.v1", "identity_hash": "a".repeat(64),
                      "cli_id": "local-cli.gh@2", "surface": "cli", "display_name": "GitHub CLI",
                      "deep_link": "/extensions/local-cli/local-cli.gh%402",
                      "card_recommendation": {"state": "allowed", "capabilities": ["read-only"]}});
    rusqlite::Connection::open(store.config.guard_home().join("guard.db"))
        .unwrap()
        .execute(
            "UPDATE approval_requests SET extension_allow_hint_json = ?1 WHERE request_id = ?2",
            rusqlite::params![hint.to_string(), request_id],
        )
        .unwrap();
    assert_eq!(
        detail(&request_id, "", false, LOCAL, &store.config, &store.reads),
        None
    );
    store.reads.mark_standalone();
    let (status, body, _) =
        detail(&request_id, "", false, LOCAL, &store.config, &store.reads).unwrap();
    assert_eq!(status, 200);
    assert_eq!(body["request_id"], json!(request_id));
    assert!(body.get("extension_allow_hint").is_none());
}

#[test]
fn local_connector_advice_uses_the_current_observation_and_pending_risks() {
    let store = store("page_mixed");
    let (_, page, _) = list("status=pending", true, &store.config, &store.reads).unwrap();
    let request_id = page["items"][0]["request_id"].as_str().unwrap();
    let identity = "a".repeat(64);
    let cli_id = "local-cli.lanectl-0123abcd";
    let hint = json!({
        "schema": "guard.connector-setup-hint.v1", "identity_hash": identity,
        "cli_id": cli_id, "surface": "cli", "display_name": "lanectl",
        "deep_link": "/extensions/local-cli/local-cli.lanectl-0123abcd",
        "card_recommendation": {"state": "allowed", "capabilities": []},
        "risk_classes": ["destructive", "network_egress"],
    });
    let db = rusqlite::Connection::open(store.config.guard_home().join("guard.db")).unwrap();
    db.execute(
        "insert into local_cli_observation
           (cli_id, identity_hash, kind, name, example_label, observed_count, last_seen_at, surface)
         values (?1, ?2, 'executable', 'lanectl', 'lanectl status', 1, '2026-10-17T10:00:00Z', 'cli')",
        rusqlite::params![cli_id, identity],
    )
    .unwrap();
    db.execute(
        "update approval_requests set extension_allow_hint_json = ?1, queue_group_id = ?2
         where request_id = ?3",
        rusqlite::params![
            hint.to_string(),
            format!("connector:{identity}:fingerprint"),
            request_id
        ],
    )
    .unwrap();
    store.reads.mark_standalone();
    let view: guard_contracts::ApprovalExtensionControlViewV1 = serde_json::from_value(json!({
        "snapshot": {"health": "protected", "revision": 7, "catalog_digest": "d", "layers": []},
        "managed_revision": 1,
        "registry_catalog_digest": "d",
    }))
    .unwrap();
    let (_, hosted, _) = detail(request_id, "", true, LOCAL, &store.config, &store.reads).unwrap();
    assert!(hosted.get("connector_recommendation").is_none());
    assert!(hosted.get("extension_allow_hint").is_none());
    let approval = hosted.as_object().unwrap();
    let shaped = recommend::shape(&hint, "connector").unwrap();
    let render = || {
        recommend::connector_detail(
            approval.clone(),
            &shaped,
            &store.config,
            &store.reads,
            Some(view.clone()),
        )
        .unwrap()
    };
    let result = render();
    assert!(result.get("extension_allow_hint").is_none());
    let advice = &result["connector_recommendation"];
    assert_eq!(advice["status"], "approval_gate_required");
    assert_eq!(advice["revision"], 7);
    assert_eq!(advice["caution"], true);
    assert_eq!(advice["caution_risk_classes"], json!(["destructive"]));
    assert_eq!(
        advice["setup_request"],
        json!({
            "cli_id": cli_id, "identity_hash": identity, "name": "lanectl",
            "kind": "executable", "state": "allowed", "connector_group_request_id": request_id,
            "example_label": "lanectl status",
        })
    );
    assert_eq!(
        advice["setup_href"],
        format!("/extensions/local-cli/{cli_id}?setup={request_id}&identity={identity}")
    );
    db.execute(
        "update approval_requests set status = 'resolved' where request_id = ?",
        [request_id],
    )
    .unwrap();
    assert!(render().get("connector_recommendation").is_none());
    db.execute(
        "update approval_requests set status = 'pending' where request_id = ?",
        [request_id],
    )
    .unwrap();
    db.execute(
        "update local_cli_observation set identity_hash = ?1 where cli_id = ?2",
        rusqlite::params!["b".repeat(64), cli_id],
    )
    .unwrap();
    assert!(render().get("connector_recommendation").is_none());
}
