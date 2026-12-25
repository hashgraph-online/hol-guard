use super::super::tests::{binding, local_store, sign_decision, workspace, SIGNED_AT};
use super::*;
use crate::browser_leak::tests::{fetch, having_read, judged, LEAKING};
use crate::browser_leak_key::of_review;
use rusqlite::params;

const HARNESS: &str = "claude-code";

/// One saved decision as the approval gate files it.
fn save(connection: &Connection, key: &str, action: &str, source: &str) {
    connection
        .execute(
            "insert into policy_decisions
             (harness, scope, artifact_id, action, artifact_hash, source, created_at, updated_at,
              expires_at)
             values (?1, 'artifact', ?2, ?3, null, ?4, ?5, ?5, null)",
            params![HARNESS, key, action, source, SIGNED_AT],
        )
        .unwrap();
    sign_decision(connection, connection.last_insert_rowid());
}

struct Store {
    home: String,
    workspace: String,
    connection: Connection,
}

impl Store {
    fn new(tag: &str) -> Self {
        let (path, connection) = local_store(tag);
        Self {
            home: path.parent().unwrap().to_str().unwrap().to_owned(),
            workspace: workspace(tag),
            connection,
        }
    }

    /// What the store leaves of `result` for the call `payload`.
    fn left(&self, payload: &Value, result: &Object) -> Option<Object> {
        let payload = payload.as_object().unwrap();
        let binding = binding();
        let context = Context {
            harness: HARNESS,
            payload,
            recorded_payload: payload,
            workspace: &self.workspace,
            home_dir: &self.home,
            guard_home: &self.home,
            binding: &binding,
            hint: None,
        };
        settled(&context, &self.connection, result)
    }
}

/// A held call of `session`, Guard's answer to it, and the key its Always allow saves.
fn held(session: &str, id: &str, url: &str) -> (Value, Object, String) {
    let payload = fetch(session, id, url);
    let result = serde_json::to_value(judged(&payload)).unwrap();
    let result = result.as_object().unwrap().clone();
    let text = |name: &str| result[name].as_str().unwrap().to_owned();
    let key = of_review(&text("reason_code"), &text("reason")).expect("the hold names a pair");
    (payload, result, key)
}

#[test]
fn an_allowed_pair_lets_the_call_run_in_every_later_session() {
    let store = Store::new("leaving-pair");
    having_read("leaving-pair-first");
    let (payload, result, key) = held("leaving-pair-first", "one", LEAKING);
    assert!(store.left(&payload, &result).is_none());
    save(&store.connection, &key, "allow", "approval-gate");
    let left = store.left(&payload, &result).expect("the pair is allowed");
    assert_eq!(left["minimum_action"], json!("allow"));

    having_read("leaving-pair-later");
    let address = format!("{LEAKING}&page=2");
    let (payload, result, _) = held("leaving-pair-later", "one", &address);
    assert!(store.left(&payload, &result).is_some());
    let other = LEAKING.replace("collect.", "other.");
    let (payload, result, _) = held("leaving-pair-later", "two", &other);
    assert!(store.left(&payload, &result).is_none());
}

#[test]
fn only_the_persons_own_allow_counts() {
    for (tag, action, source) in [
        ("leaving-block", "block", "approval-gate"),
        ("leaving-source", "allow", "imported"),
    ] {
        let store = Store::new(tag);
        having_read(tag);
        let (payload, result, key) = held(tag, "one", LEAKING);
        save(&store.connection, &key, action, source);
        assert!(store.left(&payload, &result).is_none(), "{tag}");
    }
}

#[test]
fn a_review_for_another_reason_is_never_answered_here() {
    let tag = "leaving-other-reason";
    let store = Store::new(tag);
    having_read(tag);
    let (payload, mut result, key) = held(tag, "one", LEAKING);
    save(&store.connection, &key, "allow", "approval-gate");
    result.insert("reason_code".to_owned(), json!("native_mcp_tool_review"));
    assert!(store.left(&payload, &result).is_none());
}
