//! A launcher's question about its own step, answered without asking anyone.

use super::super::tests::{binding, bound_query, insert_decision, local_store, vectors, workspace};
use super::super::{answer, consume, query, Context, HookDirectDefer};
use super::undecided;
use rusqlite::Connection;
use serde_json::{json, Map, Value};
use std::path::PathBuf;

const RECEIPT_ONLY: &str = "guard_containment_receipt_only";

/// The bound review, over a store whose inbox holds one resolved approval.
struct Step {
    edge: Vec<u8>,
    payload: Map<String, Value>,
    workspace: String,
    guard_home: String,
    artifact_id: String,
    token: String,
    store: PathBuf,
    connection: Connection,
}

impl Step {
    /// `approved_in` is the folder that approval was given for.
    fn new(tag: &str, approved_in: Option<&str>) -> Self {
        let full = binding();
        let workspace = workspace(tag);
        let (edge, payload, artifact_id, exact) = bound_query(&full, &workspace);
        let receipt = serde_json::from_slice::<Value>(&edge).unwrap()["receipt"].clone();
        let identity =
            crate::native_exact_action_op::review_binding_for(&exact, Some(&receipt), None)
                .unwrap();
        let token = crate::native_exact_action_op::exact_action_token(&exact).unwrap();
        let (store, connection) = local_store(tag);
        let approved_in = approved_in.unwrap_or(&workspace);
        consume::tests::seed_approval(&store, &connection, &identity, approved_in);
        Self {
            edge,
            payload,
            guard_home: store.parent().unwrap().to_str().unwrap().to_owned(),
            workspace,
            artifact_id,
            token,
            store,
            connection,
        }
    }

    fn save(&self, action: &str) {
        insert_decision(
            &self.connection,
            "claude-code",
            &self.artifact_id,
            Some(&self.token),
            action,
            "approval-gate",
        );
    }

    fn requests(&self) -> i64 {
        Connection::open(&self.store)
            .unwrap()
            .query_row("select count(*) from approval_requests", [], |row| {
                row.get(0)
            })
            .unwrap()
    }

    fn with<T>(&self, receipt_only: bool, run: impl FnOnce(&Context<'_>) -> T) -> T {
        let mut payload = self.payload.clone();
        if receipt_only {
            payload.insert(RECEIPT_ONLY.to_owned(), json!(true));
        }
        let vectors = vectors();
        let ledger = consume::SpendLedger::begin();
        let result = run(&Context {
            harness: "claude-code",
            payload: &payload,
            recorded_payload: &payload,
            workspace: &self.workspace,
            home_dir: vectors["home_dir"].as_str().unwrap(),
            guard_home: &self.guard_home,
            binding: &binding(),
            hint: None,
        });
        drop(ledger);
        result
    }

    fn answered(&self, receipt_only: bool) -> Result<Value, HookDirectDefer> {
        self.with(receipt_only, |context| answer(&self.edge, context))
    }

    /// The answer where the daemon alone applies saved decisions.
    fn undecided(&self) -> Result<Value, HookDirectDefer> {
        self.with(true, |context| {
            let edge: Value = serde_json::from_slice(&self.edge).unwrap();
            let result = edge["result"].as_object().unwrap();
            let input = query::QueryInput {
                harness: context.harness,
                payload: context.payload,
                workspace: context.workspace,
                home_dir: context.home_dir,
                environment: &context.binding.exact_action_environment.as_ref().unwrap().0,
                control_digest: context
                    .binding
                    .exact_action_control_digest
                    .as_deref()
                    .unwrap(),
            };
            undecided(context, result, edge.get("receipt"), &input)
        })
    }
}

fn stands(response: &Value) {
    assert_eq!(response["policy_action"], json!("review"), "{response}");
    assert_ne!(response["decision"], json!("allow"), "{response}");
    assert_ne!(
        response["hookSpecificOutput"]["permissionDecision"],
        json!("allow"),
        "{response}"
    );
    assert!(response.get("approval_request_id").is_none(), "{response}");
    assert!(
        response.get("approval_reuse_status").is_none(),
        "{response}"
    );
}

#[test]
fn a_launchers_question_gets_the_review_and_files_no_request() {
    let step = Step::new("receipt-stands", Some("/elsewhere"));
    let before = step.requests();
    let answered = step
        .answered(true)
        .unwrap_or_else(|_| panic!("the launcher's question deferred"));
    stands(&answered["harness_response"]);
    stands(&step.undecided().unwrap_or_else(|_| panic!("deferred")));
    assert_eq!(step.requests(), before);
    // The same call from the agent still goes to the inbox.
    assert!(matches!(
        step.answered(false),
        Err(HookDirectDefer::ReviewQueue)
    ));
}

#[test]
fn a_saved_decision_still_answers_a_launchers_question() {
    for (action, status) in [("allow", "accepted"), ("block", "blocked")] {
        let step = Step::new(&format!("receipt-saved-{action}"), Some("/elsewhere"));
        step.save(action);
        let answered = step
            .answered(true)
            .unwrap_or_else(|_| panic!("a saved {action} deferred"));
        assert_eq!(
            answered["harness_response"]["approval_reuse_status"],
            json!(status)
        );
        assert!(
            matches!(step.undecided(), Err(HookDirectDefer::SavedDecision)),
            "a saved {action} was passed over"
        );
    }
}

#[test]
fn an_approve_once_is_left_to_the_route_that_spends_it() {
    let step = Step::new("receipt-once", None);
    for _ in 0..2 {
        assert!(matches!(
            step.undecided(),
            Err(HookDirectDefer::SavedDecision)
        ));
    }
    let answered = step
        .answered(true)
        .unwrap_or_else(|_| panic!("the approval was lost"));
    assert_eq!(
        answered["harness_response"]["approval_reuse_status"],
        json!("accepted")
    );
}
