//! Batch handoff keeps order, admission failures and unfinished durable work visible.

use super::*;

struct BatchJournal {
    journal: Arc<RecordingJournal>,
    appended: Mutex<Vec<Vec<String>>>,
    settled: Mutex<Vec<Vec<String>>>,
    discovery_attempts: Mutex<Vec<(String, String, String)>>,
    refuse_second: bool,
    rewrite_gate: Option<Arc<Gate>>,
}

impl BatchJournal {
    fn new(refuse_second: bool, rewrite_gate: Option<Arc<Gate>>) -> Arc<Self> {
        Arc::new(Self {
            journal: RecordingJournal::new(),
            appended: Mutex::new(Vec::new()),
            settled: Mutex::new(Vec::new()),
            discovery_attempts: Mutex::new(Vec::new()),
            refuse_second,
            rewrite_gate,
        })
    }
}

impl EvidenceJournalApi for Arc<BatchJournal> {
    fn append_journal(&self, path: &Path, record: &EvidenceRecord) -> Result<(), io::Error> {
        self.journal.append_journal(path, record)
    }

    fn append_journal_batch(
        &self,
        path: &Path,
        records: &[&EvidenceRecord],
    ) -> Vec<Result<(), io::Error>> {
        self.appended
            .lock()
            .unwrap()
            .push(records.iter().map(|r| r.record_id()).collect());
        for record in records {
            if let EvidenceRecord::McpDiscovery(record) = record {
                self.discovery_attempts.lock().unwrap().push((
                    record.actions[0].description.clone(),
                    record.occurred_at.clone(),
                    record.record_id.clone(),
                ));
            }
        }
        records
            .iter()
            .enumerate()
            .map(|(index, record)| {
                if self.refuse_second && index == 1 {
                    Err(io::Error::other("injected append refusal"))
                } else {
                    self.journal.append_journal(path, record)
                }
            })
            .collect()
    }

    fn rewrite_journal(&self, path: &Path, id: &str, max_bytes: usize) -> Result<u64, io::Error> {
        if let Some(gate) = &self.rewrite_gate {
            gate.enter();
        }
        self.journal.rewrite_journal(path, id, max_bytes)
    }

    fn rewrite_journal_batch(
        &self,
        path: &Path,
        ids: &[String],
        max_bytes: usize,
    ) -> Result<u64, io::Error> {
        self.settled.lock().unwrap().push(ids.to_vec());
        if let Some(gate) = &self.rewrite_gate {
            gate.enter();
        }
        ids.iter().try_fold(0, |invalid, id| {
            self.journal
                .rewrite_journal(path, id, max_bytes)
                .map(|n| invalid + n)
        })
    }

    fn recover_journal_records(
        &self,
        path: &Path,
        max_bytes: usize,
    ) -> Result<(Vec<Map<String, Value>>, u64), io::Error> {
        self.journal.recover_journal_records(path, max_bytes)
    }

    fn now_utc_iso(&self) -> String {
        self.journal.now_utc_iso()
    }
}

fn writer(store: Arc<StubStore>, journal: Arc<BatchJournal>) -> Arc<RuntimeHookEvidenceWriter> {
    let mut deps = deps_with_journal(Arc::clone(&journal.journal));
    deps.journal = Box::new(journal);
    Arc::new(
        RuntimeHookEvidenceWriter::new(
            store,
            deps,
            64,
            1 << 20,
            8,
            0.0,
            Some(queue_home().join("batch.jsonl")),
        )
        .unwrap(),
    )
}

#[test]
fn queued_records_append_and_settle_once_per_bounded_batch_in_order() {
    let gate = Gate::new();
    let journal = BatchJournal::new(false, None);
    let writer = writer(
        StubStore::gated(queue_home(), Arc::clone(&gate)),
        Arc::clone(&journal),
    );
    assert!(writer.submit_native_decision_receipt(&receipt("first")));
    gate.wait_for_entry();
    for index in 0..8 {
        assert!(writer.submit_native_decision_receipt(&receipt(&format!("queued-{index}"))));
    }
    gate.release();
    assert!(writer.stop(DRAIN_BUDGET_SECONDS));
    let expected = vec![
        vec!["first".to_owned()],
        (0..8).map(|i| format!("queued-{i}")).collect(),
    ];
    assert_eq!(*journal.appended.lock().unwrap(), expected);
    assert_eq!(*journal.settled.lock().unwrap(), expected);
    assert_eq!(writer.stats().receipt_processed, 9);
    assert_eq!(writer.stats().receipt_dropped, 0);
    assert!(journal.journal.records().is_empty());
}

#[test]
fn a_partial_append_refusal_cannot_reach_the_store_or_drop_other_records() {
    let gate = Gate::new();
    let journal = BatchJournal::new(true, None);
    let writer = writer(
        StubStore::gated(queue_home(), Arc::clone(&gate)),
        Arc::clone(&journal),
    );
    assert!(writer.submit_native_decision_receipt(&receipt("first")));
    gate.wait_for_entry();
    for index in 0..3 {
        assert!(writer.submit_native_decision_receipt(&receipt(&format!("queued-{index}"))));
    }
    gate.release();
    assert!(writer.stop(DRAIN_BUDGET_SECONDS));
    let stats = writer.stats();
    assert_eq!(stats.receipt_accepted, 4);
    assert_eq!(stats.receipt_processed, 3);
    assert_eq!(stats.receipt_dropped, 1);
    assert_eq!(stats.receipt_failures, 1);
    assert!(stats.degraded);
    assert_eq!(journal.settled.lock().unwrap()[1], ["queued-0", "queued-2"]);
    assert!(journal.journal.records().is_empty());
}

#[test]
fn blocked_journal_settlement_does_not_hold_the_queue_mutex() {
    let gate = Gate::new();
    let journal = BatchJournal::new(false, Some(Arc::clone(&gate)));
    let writer = writer(StubStore::new(queue_home(), false), journal);
    assert!(writer.submit_native_decision_receipt(&receipt("first")));
    gate.wait_for_entry();
    let (send, receive) = std::sync::mpsc::channel();
    let reader = {
        let writer = Arc::clone(&writer);
        thread::spawn(move || {
            send.send(writer.stats()).unwrap();
        })
    };
    let observed = receive.recv_timeout(Duration::from_secs(1));
    // Release before asserting so a regression never strands the worker.
    gate.release();
    reader.join().unwrap();
    assert!(writer.stop(DRAIN_BUDGET_SECONDS));
    assert_eq!(
        observed
            .expect("stats should not wait for journal I/O")
            .receipt_processed,
        1
    );
}

#[test]
fn an_expired_stop_journals_every_queued_batch_for_the_next_writer() {
    let gate = Gate::new();
    let journal = BatchJournal::new(false, None);
    let writer = writer(
        StubStore::gated(queue_home(), Arc::clone(&gate)),
        Arc::clone(&journal),
    );
    assert!(writer.submit_native_decision_receipt(&receipt("first")));
    gate.wait_for_entry();
    for index in 0..24 {
        assert!(writer.submit_native_decision_receipt(&receipt(&format!("queued-{index}"))));
    }
    assert!(!writer.stop(0.0));
    gate.release();
    assert!(writer.stop(0.0));
    let stats = writer.stats();
    assert_eq!(stats.receipt_accepted, 25);
    assert_eq!(stats.receipt_processed, 1);
    assert_eq!(stats.receipt_dropped, 0);
    assert_eq!(stats.receipt_durable_pending, 24);
    let retained = journal.journal.records();
    assert_eq!(
        retained.iter().map(journaled_record_id).collect::<Vec<_>>(),
        (0..24).map(|i| format!("queued-{i}")).collect::<Vec<_>>()
    );
    let recovered = queue_writer(
        StubStore::new(queue_home(), false),
        Arc::clone(&journal.journal),
        64,
    );
    assert!(recovered.stop(DRAIN_BUDGET_SECONDS));
    assert_eq!(recovered.stats().receipt_processed, 24);
    assert!(journal.journal.records().is_empty());
}

// The real worker and journal seam, with no provider or live database calls.
struct DiscoveryComposio;

impl crate::hook_evidence_writer::ComposioApi for DiscoveryComposio {
    fn observed_mcp_tool(&self, harness: &str, tool_name: &str) -> Option<ObservedMcpTool> {
        use crate::hook_evidence_writer::{ObservedCliIdentity, ObservedMcpServerIdentity};
        if harness != "codex" || tool_name != "mcp__synthetic__discover" {
            return None;
        }
        Some(ObservedMcpTool {
            harness: harness.to_owned(),
            qualified_name: tool_name.to_owned(),
            identity: ObservedCliIdentity {
                cli_id: "local-cli.mcp-synthetic".into(),
                name: "synthetic".into(),
                kind: "executable".into(),
                identity_hash: "a".repeat(64),
                example_label: "synthetic".into(),
                interpreter_name: None,
            },
            server: ObservedMcpServerIdentity {
                identity_hash: "a".repeat(64),
                command: Some("synthetic".into()),
                args_hash: "b".repeat(64),
            },
        })
    }

    fn composio_discovered_actions(
        &self,
        _tool_name: &str,
        response: &Value,
    ) -> Option<Vec<ComposioActionSchema>> {
        let description = response["data"]["tool_schemas"]["ACTION"]["description"].as_str()?;
        Some(vec![discovery_action(description)])
    }

    fn composio_workflow_proposals(
        &self,
        _tool_name: &str,
        _response: &Value,
    ) -> Option<Vec<ComposioWorkflowProposal>> {
        Some(Vec::new())
    }
}

fn discovery_action(description: &str) -> ComposioActionSchema {
    ComposioActionSchema {
        toolkit: "synthetic".into(),
        tool_slug: "ACTION".into(),
        description: description.to_owned(),
        input_schema: Map::new(),
        full_schema: true,
    }
}

fn discovery_record(description: &str, stamp: &str) -> EvidenceRecord {
    use crate::hook_evidence_writer::McpDiscoveryRecord;
    let mut record = McpDiscoveryRecord {
        record_id: description.to_owned(),
        harness: "codex".into(),
        tool_name: "mcp__synthetic__discover".into(),
        occurred_at: stamp.to_owned(),
        actions: vec![discovery_action(description)],
        proposals: Vec::new(),
        payload_bytes: 0,
        attempts: 0,
    };
    record.payload_bytes = record.serialized().len();
    EvidenceRecord::McpDiscovery(record)
}

pub(super) fn record_discovery(
    store: &StubStore,
    actions: &[ComposioActionSchema],
    seen_at: &str,
) -> Result<(), io::Error> {
    let description = actions
        .first()
        .map(|action| action.description.as_str())
        .unwrap_or("");
    let first_store_attempt = description == "retry-store"
        && !store
            .calls()
            .iter()
            .any(|call| matches!(call, StoreCall::McpDiscovery(name, _) if name == description));
    store.push(StoreCall::McpDiscovery(
        description.to_owned(),
        seen_at.to_owned(),
    ));
    if first_store_attempt {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "injected discovery wait",
        ));
    }
    Ok(())
}

fn discovery_calls(store: &StubStore) -> Vec<(String, String)> {
    store
        .calls()
        .into_iter()
        .filter_map(|call| match call {
            StoreCall::McpDiscovery(name, stamp) => Some((name, stamp)),
            _ => None,
        })
        .collect()
}

#[cfg(unix)]
#[test]
fn discovery_append_refusal_keeps_the_existing_drop_and_durable_store_retry() {
    let gate = Gate::new();
    let journal = BatchJournal::new(true, None);
    let store = StubStore::gated(queue_home(), Arc::clone(&gate));
    let mut deps = deps_with_journal(Arc::clone(&journal.journal));
    deps.journal = Box::new(Arc::clone(&journal));
    deps.composio = Arc::new(DiscoveryComposio);
    let evidence_store = Arc::clone(&store);
    let writer = RuntimeHookEvidenceWriter::new(
        evidence_store,
        deps,
        64,
        1 << 20,
        8,
        0.0,
        Some(queue_home().join("discovery-batch.jsonl")),
    )
    .unwrap();
    assert!(writer.submit_native_decision_receipt(&receipt("first")));
    gate.wait_for_entry();
    for name in [
        "first-discovery",
        "refused-append",
        "later-discovery",
        "retry-store",
    ] {
        let payload = json!({"tool_response":{"data":{"tool_schemas":{"ACTION":{
            "description":name
        }}}}});
        assert!(writer.submit_composio_discovery(
            "codex",
            "mcp__synthetic__discover",
            payload.as_object().unwrap(),
        ));
    }
    gate.release();
    assert!(writer.stop(DRAIN_BUDGET_SECONDS));
    let calls = discovery_calls(&store);
    // A refused pre-durable discovery never reaches the store, matching
    // current main. A durable store retry still inherits its original stamp.
    let names: Vec<&str> = calls.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!(
        names,
        [
            "first-discovery",
            "later-discovery",
            "retry-store",
            "retry-store"
        ]
    );
    let appends = journal.discovery_attempts.lock().unwrap();
    assert_eq!(appends.len(), 4);
    let refused = appends
        .iter()
        .find(|(name, _, _)| name == "refused-append")
        .unwrap();
    let retried = appends
        .iter()
        .find(|(name, _, _)| name == "retry-store")
        .unwrap();
    assert_eq!(calls[2].1, retried.1);
    assert_eq!(calls[2].1, calls[3].1);
    let settled = journal.settled.lock().unwrap();
    assert!(!settled.iter().flatten().any(|id| id == &refused.2));
    assert_eq!(
        settled
            .iter()
            .flatten()
            .filter(|id| *id == &retried.2)
            .count(),
        1
    );
    assert!(journal.journal.records().is_empty());
    let stats = writer.stats();
    assert_eq!(stats.accepted, 5);
    assert_eq!(stats.processed, 4);
    assert_eq!(stats.durable_pending, 0);
    assert_eq!(stats.dropped, 1);
    assert_eq!(stats.failures, 2);
    assert!(stats.degraded);
}

#[test]
fn recovered_discovery_from_a_legacy_journal_keeps_its_original_timestamp() {
    let stamp = "2026-09-27T12:00:00.123456+00:00";
    let record = discovery_record("recovered", stamp);
    let raw: Map<String, Value> = serde_json::from_slice(&record.serialized()).unwrap();
    assert!(!raw.contains_key("attempts"));
    let journal = RecordingJournal::holding(vec![raw]);
    let store = StubStore::new(queue_home(), false);
    let mut deps = deps_with_journal(Arc::clone(&journal));
    deps.composio = Arc::new(DiscoveryComposio);
    let evidence_store = Arc::clone(&store);
    let writer = RuntimeHookEvidenceWriter::new(
        evidence_store,
        deps,
        64,
        1 << 20,
        8,
        0.0,
        Some(queue_home().join("discovery-recovery.jsonl")),
    )
    .unwrap();
    assert!(writer.stop(DRAIN_BUDGET_SECONDS));
    assert_eq!(
        discovery_calls(&store),
        vec![("recovered".to_owned(), stamp.to_owned())]
    );
    assert!(journal.records().is_empty());
    let stats = writer.stats();
    assert_eq!(stats.recovered, 1);
    assert_eq!(stats.processed, 1);
    assert_eq!(stats.durable_pending, 0);
    assert_eq!(stats.dropped, 0);
}
