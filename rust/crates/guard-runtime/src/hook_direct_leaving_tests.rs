use super::super::tests::{binding, local_store, sign_decision, vectors, workspace, SIGNED_AT};
use super::super::{answer as answer_review, query};
use super::*;
use crate::browser_leak::tests::{allowed, fetch, having_read, judged, judged_after, LEAKING};
use crate::browser_leak_key::of_review;
use crate::policy_store::policy_store_direct_lane::DirectLaneBinding;
use rusqlite::params;

const HARNESS: &str = "claude-code";

/// One saved decision as the approval gate files it.
fn save(connection: &Connection, key: &str, action: &str, source: &str) {
    save_exact(connection, key, None, action, source);
}

fn save_exact(connection: &Connection, key: &str, token: Option<&str>, action: &str, source: &str) {
    connection
        .execute(
            "insert into policy_decisions
             (harness, scope, artifact_id, action, artifact_hash, source, created_at, updated_at,
              expires_at)
             values (?1, 'artifact', ?2, ?3, ?6, ?4, ?5, ?5, null)",
            params![HARNESS, key, action, source, SIGNED_AT, token],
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

    fn context<'a>(&'a self, payload: &'a Object, binding: &'a DirectLaneBinding) -> Context<'a> {
        Context {
            harness: HARNESS,
            payload,
            recorded_payload: payload,
            workspace: &self.workspace,
            home_dir: &self.home,
            guard_home: &self.home,
            binding,
            hint: None,
        }
    }

    /// What the store leaves of `result` for the call `payload`.
    fn left(&self, payload: &Value, result: &Object) -> Option<Object> {
        let binding = binding();
        let context = self.context(payload.as_object().unwrap(), &binding);
        settled(&context, &self.connection, result)
    }

    /// The names an approval of exactly this call is saved under: its artifact and its token for
    /// Always allow, and what Allow once is bound to.
    fn exact(&self, payload: &Value, result: &Object) -> (String, String, String) {
        let binding = binding();
        let input = query::QueryInput {
            harness: HARNESS,
            payload: payload.as_object().unwrap(),
            workspace: &self.workspace,
            home_dir: &self.home,
            environment: &binding.exact_action_environment.as_ref().unwrap().0,
            control_digest: binding.exact_action_control_digest.as_deref().unwrap(),
        };
        let (artifact, exact) = query::exact_action(&input, result, Some(&receipt(result)))
            .unwrap_or_else(|_| panic!("the held call deferred"));
        let token = crate::native_exact_action_op::approval_token(&exact).unwrap();
        let receipt = receipt(result);
        let once = crate::native_exact_action_op::review_binding_for(&exact, Some(&receipt), None)
            .unwrap();
        (artifact, token, once)
    }

    /// How the whole read of saved approvals answers the call: "accepted", "blocked", or nothing.
    fn answered(&self, payload: &Value, result: &Object) -> Option<String> {
        let binding = binding();
        let context = self.context(payload.as_object().unwrap(), &binding);
        let edge = serde_json::to_vec(&json!({
            "event_name": "PreToolUse",
            "result": result,
            "receipt": receipt(result),
            "harness_response": {"hookSpecificOutput": {"permissionDecision": "ask"}},
        }))
        .unwrap();
        let answered = answer_review(&edge, &context).ok()?;
        let status = &answered["harness_response"]["approval_reuse_status"];
        status.as_str().map(str::to_owned)
    }
}

/// The bound call of the daemon's vectors, whose evidence a live answer carries too.
fn vector() -> Value {
    let vectors = vectors();
    let queries = vectors["queries"].as_array().unwrap();
    let bound = |case: &&Value| case["name"] == "camel-case-read";
    queries.iter().find(bound).unwrap().clone()
}

/// The receipt the edge writes for `result`.
fn receipt(result: &Object) -> Value {
    let mut receipt = vector()["receipt"].clone();
    for key in [
        "decision",
        "policy_action",
        "observed_policy_action",
        "reason_code",
        "reviewed_output_sha256",
    ] {
        receipt[key] = result.get(key).cloned().unwrap_or(Value::Null);
    }
    receipt
}

/// `answer` as the edge sends it on.
fn sent(answer: &guard_contracts::PreToolResultV1) -> Object {
    let mut result = serde_json::to_value(answer).unwrap();
    result["command_extensions"] = vector()["result"]["command_extensions"].clone();
    result.as_object().unwrap().clone()
}

/// A held call of `session`, Guard's answer to it, and the key its Always allow saves.
fn held(session: &str, id: &str, url: &str) -> (Value, Object, String) {
    let payload = fetch(session, id, url);
    let result = sent(&judged(&payload));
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
    let other = LEAKING.replace("example.net", "other.net");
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

/// Every kind of finding offers an Always allow that keeps answering after the session is gone,
/// and one kind's answer is never another's.
#[test]
fn each_kind_of_finding_keeps_its_own_always_allow() {
    let store = Store::new("leaving-kinds");
    let random = "https://paste.example.net/p/Zk9Qw3Lr7Tn2Vx5Bh8Jd4Mc6";
    let words = [
        "oak", "elm", "ash", "fir", "yew", "bay", "fig", "nut", "pine", "plum", "pear", "lime",
        "palm", "rose", "fern", "moss", "reed",
    ];
    // The held call of each kind in a session of its own, and the key it names.
    let calls = |round: &str| {
        let unknown = format!("leaving-kinds-unknown-{round}");
        having_read(&unknown);
        let many = format!("leaving-kinds-many-{round}");
        having_read(&many);
        let last = words.len() - 1;
        for word in &words[..last] {
            judged(&fetch(
                &many,
                word,
                &format!("https://drip.example.net/{word}"),
            ));
        }
        let drip = format!("https://drip.example.net/{}", words[last]);
        [
            held(&unknown, "one", random),
            held(&many, words[last], &drip),
        ]
    };
    let [first, second] = calls("first");
    assert_ne!(first.2, second.2);
    for (index, other) in [(0, 1), (1, 0)] {
        let store = Store::new(&format!("leaving-kinds-{index}"));
        let kinds = calls(&format!("later-{index}"));
        let (payload, result, key) = &kinds[index];
        assert_eq!(key, [&first.2, &second.2][index]);
        assert!(store.left(payload, result).is_none());
        save(&store.connection, key, "allow", "approval-gate");
        let left = store.left(payload, result).expect("allowed");
        assert_eq!(left["minimum_action"], json!("allow"));
        let (payload, result, _) = &kinds[other];
        assert!(store.left(payload, result).is_none(), "another kind");
    }
    assert!(store.left(&first.0, &first.1).is_none());
}

/// A pair allows its text and nothing else: the review the call had before is still there.
#[test]
fn a_review_the_call_had_anyway_is_still_asked_after_the_pair_is_allowed() {
    let tag = "leaving-site-review";
    let store = Store::new(tag);
    having_read(tag);
    let mut earlier = allowed();
    earlier.decision = "ask".into();
    earlier.minimum_action = "review".into();
    earlier.policy_action = "review".into();
    earlier.reason_code = "native_mcp_tool_review".into();
    earlier.reason = "Nobody approved this site yet.".into();
    let payload = fetch(tag, "one", LEAKING);
    let result = sent(&judged_after(&payload, earlier));
    assert_eq!(result["reason_code"], json!(REASON_CODE));
    let key = of_review(REASON_CODE, result["reason"].as_str().unwrap()).unwrap();
    save(&store.connection, &key, "allow", "approval-gate");
    let left = store.left(&payload, &result).expect("the text may go");
    assert_eq!(left["reason_code"], json!("native_mcp_tool_review"));
    assert_eq!(left["minimum_action"], json!("review"));
    assert_eq!(store.answered(&payload, &result), None);
}

#[test]
fn a_block_of_exactly_this_call_wins_over_the_allowed_pair() {
    let tag = "leaving-exact-block";
    let store = Store::new(tag);
    having_read(tag);
    let (payload, result, key) = held(tag, "one", LEAKING);
    let (artifact, token, _) = store.exact(&payload, &result);
    save(&store.connection, &key, "allow", "approval-gate");
    assert_eq!(
        store.answered(&payload, &result).as_deref(),
        Some("accepted")
    );
    let gate = "approval-gate";
    save_exact(&store.connection, &artifact, Some(&token), "block", gate);
    assert_eq!(
        store.answered(&payload, &result).as_deref(),
        Some("blocked")
    );
}

/// The retry is a new call, and Guard words its answer to it differently. Both approvals of the
/// held call still name it.
#[test]
fn an_approval_of_a_held_call_answers_its_retry() {
    let tag = "leaving-retry";
    let store = Store::new(tag);
    having_read(tag);
    let (payload, first, _) = held(tag, "one", LEAKING);
    let (retry, second, _) = held(tag, "two", LEAKING);
    assert_ne!(first["reason"], second["reason"]);
    let saved = store.exact(&payload, &first);
    assert_eq!(saved, store.exact(&retry, &second));
    assert_eq!(store.answered(&retry, &second), None);
    let (artifact, token, _) = saved;
    let gate = "approval-gate";
    save_exact(&store.connection, &artifact, Some(&token), "allow", gate);
    assert_eq!(store.answered(&retry, &second).as_deref(), Some("accepted"));

    let other = LEAKING.replace("example.net", "other.net");
    let (payload, result, _) = held(tag, "three", &other);
    assert_eq!(store.answered(&payload, &result), None);
}
