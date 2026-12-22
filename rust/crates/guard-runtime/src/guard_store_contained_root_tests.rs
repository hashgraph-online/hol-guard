use std::path::{Path, PathBuf};

use rusqlite::Connection;
use serde_json::{json, Map, Value};

use super::*;
use crate::guard_store_cmd_vectors_tests::temp_home;

const VECTORS: &str = include_str!("../testdata/guard_store/approval_request_write_vectors.json");
const ORIGIN: &str = "http://center.invalid";

struct Store {
    connection: Connection,
    guard_home: PathBuf,
    home: PathBuf,
    workspace: PathBuf,
}

impl Store {
    fn new(tag: &str) -> Self {
        let guard_home = temp_home(&format!("root-store-{tag}"));
        let home = temp_home(&format!("root-home-{tag}"));
        let workspace = home.join("work/app");
        for folder in [&workspace, &home.join("datasets"), &home.join("archive")] {
            std::fs::create_dir_all(folder).unwrap();
        }
        let connection = Connection::open(guard_home.join("guard.db")).unwrap();
        let vectors: Value = serde_json::from_str(VECTORS).unwrap();
        for statement in vectors["schema_sql"].as_array().unwrap() {
            connection
                .execute_batch(statement.as_str().unwrap())
                .unwrap();
        }
        Self {
            connection,
            guard_home,
            home: home.clone(),
            workspace: workspace.canonicalize().unwrap(),
        }
    }

    fn text(path: &Path) -> String {
        path.to_str().unwrap().to_owned()
    }

    fn args(&self, harness: &str, roots: Value) -> Map<String, Value> {
        let mut args = Map::new();
        args.insert("harness".to_owned(), json!(harness));
        args.insert("workspace".to_owned(), json!(Self::text(&self.workspace)));
        args.insert("home".to_owned(), json!(Self::text(&self.home)));
        args.insert("roots".to_owned(), roots);
        args.insert("now".to_owned(), json!("2026-12-13T12:00:00+00:00"));
        args
    }

    fn queue(&self, args: &Map<String, Value>) -> StoreResult<Value> {
        queue(
            &self.connection,
            &Self::text(&self.guard_home),
            "guard",
            ORIGIN,
            &Args(args),
        )
    }

    fn rows(&self) -> Vec<(String, String, String, String, String, String)> {
        let mut statement = self
            .connection
            .prepare(
                "select request_id, artifact_id, artifact_type, recommended_scope, \
                 approval_url, oauth_source from approval_requests order by rowid",
            )
            .unwrap();
        statement
            .query_map([], |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                ))
            })
            .unwrap()
            .map(Result::unwrap)
            .collect()
    }
}

impl Drop for Store {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.guard_home);
        let _ = std::fs::remove_dir_all(&self.home);
    }
}

#[test]
fn each_admitted_folder_is_queued_once_as_an_artifact_review() {
    let store = Store::new("queued");
    let datasets = Store::text(&store.home.join("datasets"));
    let archive = Store::text(&store.home.join("archive"));
    let args = store.args("codex", json!([datasets, archive]));
    let first = store.queue(&args).unwrap();
    let ids = first["request_ids"].as_array().unwrap().clone();
    assert_eq!(ids.len(), 2);
    let rows = store.rows();
    assert_eq!(rows.len(), 2);
    let workspace = Store::text(&store.workspace);
    for (row, root) in rows.iter().zip([&datasets, &archive]) {
        assert!(ids.contains(&json!(row.0)));
        assert_eq!(
            row.1,
            crate::contained_root_grant::artifact_id("codex", &workspace, root)
        );
        assert_eq!(row.2, "file_read_request");
        assert_eq!(row.3, "artifact");
        assert_eq!(row.4, format!("{ORIGIN}/requests/{}", row.0));
        assert_eq!(row.5, "guard");
    }
    // The same folders again keep their pending requests.
    let again = store.queue(&args).unwrap();
    assert_eq!(again["request_ids"], first["request_ids"]);
    assert_eq!(store.rows().len(), 2);
}

#[test]
fn a_folder_with_a_saved_decision_is_not_asked_about_again() {
    let store = Store::new("decided");
    let datasets = Store::text(&store.home.join("datasets"));
    let archive = Store::text(&store.home.join("archive"));
    let workspace = Store::text(&store.workspace);
    store
        .connection
        .execute_batch("drop trigger if exists trg_policy_decisions_authority_insert")
        .unwrap();
    store
        .connection
        .execute(
            "insert into policy_decisions (harness, scope, artifact_id, action, source, \
             updated_at) values ('codex', 'artifact', ?1, 'block', 'approval-gate', \
             '2026-12-13T12:00:00+00:00')",
            [crate::contained_root_grant::artifact_id(
                "codex", &workspace, &datasets,
            )],
        )
        .unwrap();
    let queued = store
        .queue(&store.args("codex", json!([datasets, archive])))
        .unwrap();
    assert_eq!(queued["request_ids"].as_array().unwrap().len(), 1);
    let rows = store.rows();
    assert_eq!(rows.len(), 1);
    assert_eq!(
        rows[0].1,
        crate::contained_root_grant::artifact_id("codex", &workspace, &archive)
    );
}

#[test]
fn a_folder_whose_allow_once_has_expired_is_asked_about_again() {
    let store = Store::new("expired");
    let datasets = Store::text(&store.home.join("datasets"));
    let archive = Store::text(&store.home.join("archive"));
    let workspace = Store::text(&store.workspace);
    store
        .connection
        .execute_batch("drop trigger if exists trg_policy_decisions_authority_insert")
        .unwrap();
    // `datasets` was allowed once and that answer has lapsed; `archive`'s
    // answer still holds.
    for (root, expires) in [
        (&datasets, "2026-12-13T11:00:00+00:00"),
        (&archive, "2026-12-13T13:00:00+00:00"),
    ] {
        store
            .connection
            .execute(
                "insert into policy_decisions (harness, scope, artifact_id, action, source, \
                 updated_at, expires_at) values ('codex', 'artifact', ?1, 'allow', \
                 'approval-gate', '2026-12-13T10:00:00+00:00', ?2)",
                rusqlite::params![
                    crate::contained_root_grant::artifact_id("codex", &workspace, root),
                    expires
                ],
            )
            .unwrap();
    }
    let queued = store
        .queue(&store.args("codex", json!([datasets, archive])))
        .unwrap();
    assert_eq!(queued["request_ids"].as_array().unwrap().len(), 1);
    let rows = store.rows();
    assert_eq!(
        rows[0].1,
        crate::contained_root_grant::artifact_id("codex", &workspace, &datasets)
    );
}

#[test]
fn folders_the_resident_does_not_admit_are_skipped() {
    let store = Store::new("skipped");
    let outside = temp_home("root-outside");
    let args = store.args(
        "codex",
        json!([
            Store::text(&outside),
            Store::text(&store.workspace),
            Store::text(&store.home),
            format!("{}/datasets/../archive", Store::text(&store.home)),
            "relative/folder",
        ]),
    );
    assert_eq!(store.queue(&args).unwrap(), json!({"request_ids": []}));
    assert!(store.rows().is_empty());
    let _ = std::fs::remove_dir_all(outside);
}

#[test]
fn a_malformed_proposal_queues_nothing() {
    let store = Store::new("malformed");
    let datasets = Store::text(&store.home.join("datasets"));
    for args in [
        store.args("", json!([datasets])),
        store.args("codex harness", json!([datasets])),
        store.args("codex", json!(datasets)),
        store.args("codex", json!([datasets, 7])),
        store.args("codex", json!(vec![datasets.clone(); MAX_ROOTS + 1])),
    ] {
        assert!(store.queue(&args).is_err());
    }
    assert!(store.rows().is_empty());
}

#[test]
fn the_method_is_a_store_write() {
    assert!(matches!(
        crate::guard_store_op_kind::method_kind(METHOD),
        Some(crate::guard_store_op_kind::Kind::Write)
    ));
}
