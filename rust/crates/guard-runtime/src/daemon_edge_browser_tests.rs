use std::cell::RefCell;

use rusqlite::Connection;
use serde_json::{json, Map, Value};

use super::*;
use crate::daemon_route_paths::{
    browser_connect_session_allowed, hosted_dashboard_api_path, local_surface_session_allowed,
    requires_header_token,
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
        crate::browser_notice_state::create_for_test(&store);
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
        self.call_filing(method, path, body, clear, &no_file)
    }

    fn call_filing(
        &self,
        method: &str,
        path: &str,
        body: Value,
        clear: Clear<'_>,
        file: File<'_>,
    ) -> RouteAnswer {
        let bytes = if body.is_null() {
            Vec::new()
        } else {
            serde_json::to_vec(&body).unwrap()
        };
        serve(&self.config, NOW, method, path, &bytes, clear, file)
    }
}

fn no_clear(_: &Map<String, Value>) -> Option<i64> {
    panic!("no clear expected")
}

fn no_file(_: &Map<String, Value>) -> Option<i64> {
    panic!("no filed row expected")
}

#[test]
fn the_routes_need_the_token_and_stay_off_the_hosted_list() {
    for path in [
        "/v1/browser/sessions",
        "/v1/browser/grants",
        "/v1/browser/grants/revoke/preview",
        "/v1/browser/grants/revoke",
        "/v1/browser/sites",
        "/v1/browser/sites/forget/preview",
        "/v1/browser/sites/forget",
        "/v1/browser/sites/block/preview",
        "/v1/browser/sites/block",
        "/v1/browser/drivers",
        "/v1/browser/routes",
    ] {
        assert!(requires_header_token(path), "{path}");
        assert!(!hosted_dashboard_api_path(path), "{path}");
        assert!(local_surface_session_allowed("POST", path), "{path}");
    }
    assert!(owns("GET", "/v1/browser/sessions"));
    assert!(!owns("DELETE", "/v1/browser/grants"));
    let path = "/v1/browser/drivers/unlisted";
    assert!(requires_header_token(path));
    assert!(!hosted_dashboard_api_path(path));
    assert!(local_surface_session_allowed("GET", path));
    assert!(!browser_connect_session_allowed("GET", path));
    assert!(owns("GET", path));
    assert!(!owns("POST", path));
    assert!(!owns("DELETE", path));
    assert!(!owns("GET", "/v1/browser/drivers/unlisted/extra"));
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
fn a_site_forget_clears_exactly_the_previewed_rows() {
    let edge = Edge::new();
    edge.file_grant();
    let origin = guard_policy_snapshot::digest_bytes(b"https://shop.example.test");
    let deny = format!("browser-deny:v1:site:{origin}");
    let store = edge.store();
    store
        .execute(
            "insert into policy_decisions (harness, scope, artifact_id, action, source, \
             created_at, updated_at) values ('codex', 'artifact', ?1, 'block', \
             'approval-gate', '2027-01-15T07:00:00+00:00', '2027-01-15T07:00:00+00:00')",
            [&deny],
        )
        .unwrap();
    let id = store.last_insert_rowid();
    drop(store);
    let listed = edge.call("GET", "/v1/browser/sites", Value::Null, &no_clear);
    assert_eq!(listed.status, 200, "{}", listed.body);
    let site = json!({ "site": "https://shop.example.test" });
    let preview = edge.call("POST", "/v1/browser/sites/forget/preview", site, &no_clear);
    assert_eq!(preview.status, 200, "{}", preview.body);
    let proof = preview.body["challenge"].as_str().unwrap().to_owned();
    let seen = RefCell::new(Vec::new());
    let clear = |filters: &Map<String, Value>| {
        seen.borrow_mut().push(Value::Object(filters.clone()));
        Some(1)
    };
    let body = json!({ "site": "https://shop.example.test", "proof": proof });
    let forgot = edge.call("POST", "/v1/browser/sites/forget", body, &clear);
    assert_eq!(forgot.status, 200, "{}", forgot.body);
    assert_eq!(forgot.body["forgotten"], 1);
    assert_eq!(
        seen.borrow().as_slice(),
        [json!({
            "decision_ids": [id],
            "scope": "artifact",
            "source": "approval-gate",
        })]
    );
}

#[test]
fn a_site_block_files_one_row_for_every_harness() {
    let edge = Edge::new();
    edge.file_grant();
    let site = json!({ "site": "https://shop.example.test" });
    let preview = edge.call("POST", "/v1/browser/sites/block/preview", site, &no_clear);
    assert_eq!(preview.status, 200, "{}", preview.body);
    let proof = preview.body["challenge"].as_str().unwrap().to_owned();
    let seen = RefCell::new(Vec::new());
    let file = |row: &Map<String, Value>| {
        seen.borrow_mut().push(Value::Object(row.clone()));
        Some(42)
    };
    let body = json!({ "site": "https://shop.example.test", "proof": proof });
    let blocked = edge.call_filing("POST", "/v1/browser/sites/block", body, &no_clear, &file);
    assert_eq!(blocked.status, 200, "{}", blocked.body);
    assert_eq!(blocked.body["decision_id"], 42);
    let origin = guard_policy_snapshot::digest_bytes(b"https://shop.example.test");
    assert_eq!(
        seen.borrow().as_slice(),
        [json!({
            "harness": "*",
            "scope": "artifact",
            "artifact_id": format!("browser-deny:v1:site:{origin}"),
            "artifact_hash": null,
            "workspace": null,
            "publisher": null,
            "action": "block",
            "reason": "Blocked on this site from Guard settings.",
            "owner": null,
            "source": "approval-gate",
            "expires_at": null,
        })]
    );
}

#[test]
fn a_failed_site_block_answers_unavailable() {
    let edge = Edge::new();
    let site = json!({ "site": "example.test" });
    let preview = edge.call("POST", "/v1/browser/sites/block/preview", site, &no_clear);
    let proof = preview.body["challenge"].as_str().unwrap().to_owned();
    let body = json!({ "site": "example.test", "proof": proof });
    let failed = edge.call_filing("POST", "/v1/browser/sites/block", body, &no_clear, &|_| {
        None
    });
    assert_eq!(failed.status, 503);
    assert_eq!(failed.body["error"], STORE_UNAVAILABLE);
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

#[test]
fn a_stop_clears_the_grants_of_the_stopped_session() {
    let edge = Edge::new();
    let id = edge.file_grant();
    let store = edge.store();
    crate::browser_live::prepare(&store).unwrap();
    let session = "abc";
    store
        .execute(
            "update policy_decisions set artifact_id = ?1",
            ["browser-grant:v2:driver:session:abc:site:d"],
        )
        .unwrap();
    edge.file_grant();
    store
        .execute(
            "insert into browser_live_sessions values (?1, 'codex', 'mcp', 'unknown', ?2, ?2)",
            rusqlite::params![session, i64::try_from(NOW / 1_000).unwrap()],
        )
        .unwrap();
    drop(store);
    let cleared = std::cell::RefCell::new(Vec::new());
    let answer = edge.call(
        "POST",
        "/v1/browser/live/control",
        json!({"action": "stop", "session": session}),
        &|filters| {
            cleared.borrow_mut().push(filters["decision_ids"].clone());
            Some(1)
        },
    );
    assert_eq!(answer.status, 200);
    assert_eq!(answer.body["sessions"], 1);
    assert_eq!(*cleared.borrow(), [json!([id])]);
}

#[test]
fn an_ended_session_loses_its_own_grants_only() {
    let edge = Edge::new();
    let ended = edge.file_grant();
    let session = "0123456789abcdef0123456789abcdef";
    let name = crate::browser_grant_scope::session_ref_digest(Some(session)).unwrap();
    let store = edge.store();
    store
        .execute(
            "update policy_decisions set artifact_id = ?1",
            [format!("browser-grant:v2:driver:own:session:{name}")],
        )
        .unwrap();
    drop(store);
    edge.file_grant();
    let cleared = std::cell::RefCell::new(Vec::new());
    let clear = |filters: &Map<String, Value>| {
        cleared.borrow_mut().push(filters["decision_ids"].clone());
        Some(1)
    };
    let path = "/v1/browser/session/ended";
    let answer = edge.call("POST", path, json!({"session": session}), &clear);
    assert_eq!(answer.status, 200);
    assert_eq!(answer.body, json!({"grants_removed": 1, "grants_left": 0}));
    assert_eq!(*cleared.borrow(), [json!([ended])]);
    for wrong in [
        json!({}),
        json!({"session": "abc"}),
        json!({"session": session, "all": true}),
    ] {
        assert_eq!(edge.call("POST", path, wrong, &no_clear).status, 400);
    }
}

#[test]
fn forgetting_the_device_clears_every_grant_and_says_what_is_left() {
    let edge = Edge::new();
    edge.file_grant();
    edge.file_grant();
    let path = "/v1/browser/forget-device";
    let forget = |clear: Clear<'_>| {
        let preview = edge.call("POST", &format!("{path}/preview"), json!({}), &no_clear);
        assert_eq!(preview.body["grants"], 2);
        let proof = preview.body["challenge"].clone();
        edge.call("POST", path, json!({"proof": proof}), clear)
    };
    let failed = forget(&|_| None);
    assert_eq!(failed.body["forgotten"], false);
    assert_eq!(failed.body["grants_left"], 2);
    let remove = |filters: &Map<String, Value>| {
        let id = filters["decision_ids"][0].as_i64().unwrap();
        let removed = edge
            .store()
            .execute("delete from policy_decisions where decision_id = ?1", [id]);
        i64::try_from(removed.unwrap()).ok()
    };
    // An approval saves one more grant while the listed ones are being removed.
    let saved = std::cell::Cell::new(false);
    let raced = forget(&|filters| {
        let removed = remove(filters);
        if !saved.replace(true) {
            edge.file_grant();
        }
        removed
    });
    assert_eq!(raced.body["forgotten"], false);
    assert_eq!(raced.body["grants_left"], 1);
    edge.file_grant();
    let done = forget(&remove);
    assert_eq!(done.status, 200);
    assert_eq!(done.body["forgotten"], true);
    assert_eq!(done.body["grants_removed"], 2);
    assert_eq!(done.body["grants_left"], 0);
}

#[test]
fn unlisted_read_never_creates_the_store_or_migrates_it() {
    let edge = Edge::new();
    let path = "/v1/browser/drivers/unlisted";
    let db = edge.home.path().join("guard.db");
    assert!(!db.exists());
    assert_eq!(edge.call("GET", path, Value::Null, &no_clear).status, 503);
    assert!(!db.exists());

    let store = edge.store();
    store
        .execute_batch(
            "create table approval_requests (request_id text primary key, harness text,
          action_envelope_json text, browser_intent_json text, created_at text)",
        )
        .unwrap();
    let version: i64 = store
        .query_row("pragma schema_version", [], |row| row.get(0))
        .unwrap();
    let answer = edge.call("GET", path, Value::Null, &no_clear);
    assert_eq!(answer.status, 200);
    assert_eq!(
        answer.body,
        json!({"partial": false, "sampled": 0, "tools": []})
    );
    let after: i64 = store
        .query_row("pragma schema_version", [], |row| row.get(0))
        .unwrap();
    assert_eq!(version, after);
    let tables: i64 = store
        .query_row(
            "select count(*) from sqlite_master where type='table'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(tables, 1);
}
