use std::collections::BTreeSet;
use std::path::PathBuf;

use rusqlite::{params, Connection};
use serde_json::{Map, Value};

use super::super::tests::{binding, local_store, sign_decision, SIGNED_AT};
use super::*;

const HARNESS: &str = "codex";

struct Fixture {
    guard_home: String,
    connection: Connection,
    home: PathBuf,
    workspace: String,
    datasets: String,
}

impl Fixture {
    fn new(tag: &str, entry: bool) -> Self {
        let (path, connection) = local_store(&format!("root-grant-{tag}"));
        let guard_home = path.parent().unwrap().to_path_buf();
        // Off is a recorded choice: a missing file is the platform default.
        let (on, declined) = if entry {
            (BTreeSet::from([HARNESS.to_owned()]), BTreeSet::new())
        } else {
            (BTreeSet::new(), BTreeSet::from([HARNESS.to_owned()]))
        };
        let gate = guard_command::contained_entry::Gate::with_declined(on, declined).unwrap();
        guard_command::contained_entry::write(&guard_home, &gate).unwrap();
        let home =
            std::env::temp_dir().join(format!("hg-root-grant-home-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        std::fs::create_dir_all(home.join("work/app")).unwrap();
        std::fs::create_dir_all(home.join("datasets")).unwrap();
        std::fs::write(home.join("datasets/report.csv"), "a,b\n").unwrap();
        let home = home.canonicalize().unwrap();
        Self {
            guard_home: guard_home.to_str().unwrap().to_owned(),
            connection,
            workspace: home.join("work/app").to_str().unwrap().to_owned(),
            datasets: home.join("datasets").to_str().unwrap().to_owned(),
            home,
        }
    }

    fn payload(&self, receipt_only: bool) -> Map<String, Value> {
        let mut payload = json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": {"command": format!("wc -l {}/report.csv", self.datasets)},
        })
        .as_object()
        .unwrap()
        .clone();
        if receipt_only {
            payload.insert(RECEIPT_ONLY_FIELD.to_owned(), Value::Bool(true));
        }
        payload
    }

    fn attached(&self, payload: &Map<String, Value>, receipt: Value) -> Value {
        let bound = binding();
        let home = self.home.to_str().unwrap();
        let context = Context {
            harness: HARNESS,
            payload,
            recorded_payload: payload,
            workspace: &self.workspace,
            home_dir: home,
            guard_home: &self.guard_home,
            binding: &bound,
            hint: None,
        };
        let mut response = receipt;
        attach(&mut response, &context);
        response
    }

    /// Save `action` the way the approval gate saves an answer to the
    /// proposal the resident queued for the datasets folder: under the
    /// proposal's own artifact id and hash.
    fn save(&self, action: &str, source: &str) {
        let proposal = crate::contained_root_grant::proposal_request(
            HARNESS,
            &self.workspace,
            &self.datasets,
            &self.home,
            "req-root",
            "http://center.invalid",
        );
        self.save_row(
            action,
            source,
            proposal["artifact_id"].as_str().unwrap(),
            proposal["artifact_hash"].as_str(),
        );
    }

    fn save_row(&self, action: &str, source: &str, id: &str, hash: Option<&str>) {
        self.connection
            .execute(
                "insert into policy_decisions
                 (harness, scope, artifact_id, action, artifact_hash, source, created_at,
                  updated_at, expires_at)
                 values (?1, 'artifact', ?2, ?3, ?4, ?5, ?6, ?6, '2999-01-01T00:00:00+00:00')",
                params![HARNESS, id, action, hash, source, SIGNED_AT],
            )
            .unwrap();
        sign_decision(&self.connection, self.connection.last_insert_rowid());
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.home);
    }
}

fn receipt() -> Value {
    json!({
        "decision": "deny",
        "policy_action": "sandbox-required",
        "reason_code": WORKSPACE_REASON,
        "required_execution_profile": WORKSPACE_PROFILE,
        "command_binding_digest": "digest",
    })
}

#[test]
fn a_saved_allow_lists_its_folder_on_the_sink_receipt() {
    let fixture = Fixture::new("allowed", true);
    let payload = fixture.payload(true);
    // No allow yet: the receipt is unchanged.
    assert_eq!(fixture.attached(&payload, receipt()), receipt());
    fixture.save("allow", "approval-gate");
    let attached = fixture.attached(&payload, receipt());
    assert_eq!(attached[ROOTS_FIELD], json!([fixture.datasets]));
}

#[test]
fn only_the_sink_receipt_with_entry_on_carries_roots() {
    let fixture = Fixture::new("scoped", true);
    fixture.save("allow", "approval-gate");
    // The hook's own answer is not the sink's receipt.
    assert_eq!(
        fixture.attached(&fixture.payload(false), receipt()),
        receipt()
    );
    // Another kind of answer is left alone.
    let mut review = receipt();
    review["policy_action"] = json!("review");
    assert_eq!(
        fixture.attached(&fixture.payload(true), review.clone()),
        review
    );
    let off = Fixture::new("scoped-off", false);
    off.save("allow", "approval-gate");
    assert_eq!(off.attached(&off.payload(true), receipt()), receipt());
}

#[test]
fn a_block_or_an_allow_from_elsewhere_grants_nothing() {
    let blocked = Fixture::new("blocked", true);
    blocked.save("block", "approval-gate");
    assert_eq!(
        blocked.attached(&blocked.payload(true), receipt()),
        receipt()
    );
    let imported = Fixture::new("imported", true);
    imported.save("allow", "policy-import");
    assert_eq!(
        imported.attached(&imported.payload(true), receipt()),
        receipt()
    );
}

#[test]
fn an_allow_saved_for_another_folder_hash_grants_nothing() {
    let fixture = Fixture::new("other-hash", true);
    let id = artifact_id(HARNESS, &fixture.workspace, &fixture.datasets);
    let elsewhere = artifact_hash(&fixture.workspace, "/somewhere/else");
    fixture.save_row("allow", "approval-gate", &id, Some(&elsewhere));
    assert_eq!(
        fixture.attached(&fixture.payload(true), receipt()),
        receipt()
    );
}
