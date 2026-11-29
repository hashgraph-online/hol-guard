use std::cell::RefCell;

use rusqlite::Connection;
use serde_json::{json, Map, Value};

use super::*;
use crate::daemon_route_paths::{
    hosted_dashboard_api_path, local_surface_session_allowed, requires_header_token,
};

/// 2027-01-15T08:00:00Z.
const NOW: u64 = 1_800_000_000_000;
const SELECTOR: &str = "mcp-temporary-grant:v1:abc:category:browser_navigation";

struct Edge {
    home: tempfile::TempDir,
    config: ReadConfig,
}

impl Edge {
    fn new() -> Self {
        let home = tempfile::tempdir().unwrap();
        let db = home.path().join("guard.db");
        let handshake = json!({
            "schema": super::super::HANDSHAKE_SCHEMA,
            format!("{}_token", "auth"): "browser-test-value",
            "guard_home": home.path().to_str().unwrap(),
            "store_path": db.to_str().unwrap(),
            "source": "default",
            "busy_timeout_ms": 2000,
        });
        Self {
            config: ReadConfig::from_line(&serde_json::to_vec(&handshake).unwrap()).unwrap(),
            home,
        }
    }

    fn store(&self) -> Connection {
        Connection::open(self.home.path().join("guard.db")).unwrap()
    }

    fn file_grant(&self) -> i64 {
        let store = self.store();
        store
            .execute_batch(
                "create table if not exists policy_decisions (
                   decision_id integer primary key, harness text not null,
                   scope text not null, artifact_id text, action text not null,
                   source text not null, created_at text not null,
                   updated_at text not null, expires_at text);",
            )
            .unwrap();
        store
            .execute(
                "insert into policy_decisions (harness, scope, artifact_id, action, source, \
                 created_at, updated_at, expires_at) values ('codex', 'artifact', ?1, 'allow', \
                 'approval-gate', '2027-01-15T07:00:00+00:00', '2027-01-15T07:00:00+00:00', \
                 '2027-01-15T09:00:00+00:00')",
                [SELECTOR],
            )
            .unwrap();
        store.last_insert_rowid()
    }

    fn call(&self, method: &str, path: &str, body: Value, clear: Clear<'_>) -> RouteAnswer {
        let bytes = if body.is_null() {
            Vec::new()
        } else {
            serde_json::to_vec(&body).unwrap()
        };
        serve(&self.config, NOW, method, path, &bytes, clear)
    }
}

fn no_clear(_: &Map<String, Value>) -> Option<i64> {
    panic!("no clear expected")
}

#[test]
fn the_routes_need_the_token_and_stay_off_the_hosted_list() {
    for path in [
        "/v1/browser/sessions",
        "/v1/browser/grants",
        "/v1/browser/grants/revoke/preview",
        "/v1/browser/grants/revoke",
    ] {
        assert!(requires_header_token(path), "{path}");
        assert!(!hosted_dashboard_api_path(path), "{path}");
        assert!(local_surface_session_allowed("POST", path), "{path}");
    }
    assert!(owns("GET", "/v1/browser/sessions"));
    assert!(!owns("DELETE", "/v1/browser/grants"));
}

#[test]
fn the_session_list_creates_the_tables_in_the_daemon_store() {
    let edge = Edge::new();
    let answer = edge.call("GET", "/v1/browser/sessions", Value::Null, &no_clear);
    assert_eq!(answer.status, 200, "{}", answer.body);
    assert_eq!(answer.body, json!({ "sessions": [] }));
    let tables: i64 = edge
        .store()
        .query_row(
            "select count(*) from sqlite_master where name = 'guard_browser_sessions'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(tables, 1);
}

#[test]
fn a_revoke_clears_exactly_the_previewed_row() {
    let edge = Edge::new();
    let id = edge.file_grant();
    let listed = edge.call("GET", "/v1/browser/grants", Value::Null, &no_clear);
    assert_eq!(listed.body["grants"][0]["decision_id"], id);
    assert_eq!(listed.body["grants"][0]["remaining_seconds"], 3600);
    let preview = edge.call(
        "POST",
        "/v1/browser/grants/revoke/preview",
        json!({ "decision_id": id }),
        &no_clear,
    );
    assert_eq!(preview.status, 200, "{}", preview.body);
    let proof = preview.body["challenge"].as_str().unwrap().to_owned();
    let seen = RefCell::new(Vec::new());
    let clear = |filters: &Map<String, Value>| {
        seen.borrow_mut().push(Value::Object(filters.clone()));
        Some(1)
    };
    let body = json!({ "decision_id": id, "proof": proof });
    let revoked = edge.call("POST", "/v1/browser/grants/revoke", body.clone(), &clear);
    assert_eq!(revoked.status, 200, "{}", revoked.body);
    assert_eq!(revoked.body, json!({ "decision_id": id, "revoked": true }));
    assert_eq!(
        seen.borrow().as_slice(),
        [json!({
            "decision_ids": [id],
            "harness": "codex",
            "artifact_id": SELECTOR,
            "source": "approval-gate",
        })]
    );
    let again = edge.call("POST", "/v1/browser/grants/revoke", body, &no_clear);
    assert_eq!(again.status, 403);
}

#[test]
fn a_failed_clear_answers_unavailable() {
    let edge = Edge::new();
    let id = edge.file_grant();
    let preview = edge.call(
        "POST",
        "/v1/browser/grants/revoke/preview",
        json!({ "decision_id": id }),
        &no_clear,
    );
    let proof = preview.body["challenge"].as_str().unwrap().to_owned();
    let failed = edge.call(
        "POST",
        "/v1/browser/grants/revoke",
        json!({ "decision_id": id, "proof": proof }),
        &|_| None,
    );
    assert_eq!(failed.status, 503);
    assert_eq!(failed.body["error"], STORE_UNAVAILABLE);
}

#[test]
fn an_unopenable_store_answers_unavailable() {
    let mut edge = Edge::new();
    edge.config.store_path = edge
        .home
        .path()
        .join("missing")
        .join("guard.db")
        .to_str()
        .unwrap()
        .to_owned();
    let answer = edge.call("GET", "/v1/browser/grants", Value::Null, &no_clear);
    assert_eq!(answer.status, 503);
}
