//! Command activity and discovery admission with retained-owner outcomes.

use super::*;

/// Truthful result of submitting work owned by a retained direct record.
/// Acceptance means admitted to the writer, not persisted to the store.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EvidenceSubmission {
    Accepted,
    NotApplicable,
    Terminal,
    Retryable,
}

fn correlation_submission_error(error: io::Error) -> EvidenceSubmission {
    if error.kind() == io::ErrorKind::InvalidInput {
        EvidenceSubmission::Terminal
    } else {
        EvidenceSubmission::Retryable
    }
}

impl RuntimeHookEvidenceWriter {
    /// `submit_command_activity` (:137-177).
    #[allow(clippy::too_many_arguments)]
    pub fn submit_command_activity(
        &self,
        harness: &str,
        event: &str,
        payload: &Map<String, Value>,
        succeeded: bool,
        policy_action: Option<&str>,
        receipt_id: Option<&str>,
        prompted: bool,
        approval_reuse_status: &str,
    ) -> bool {
        self.submit_command_activity_impl(
            harness,
            event,
            payload,
            succeeded,
            policy_action,
            receipt_id,
            prompted,
            approval_reuse_status,
            true,
        ) == EvidenceSubmission::Accepted
    }

    /// A retained direct evidence record distinguishes backpressure from
    /// permanent refusal. A refused retry has not been dropped by its owner.
    #[allow(clippy::too_many_arguments)]
    pub fn submit_command_activity_outcome(
        &self,
        harness: &str,
        event: &str,
        payload: &Map<String, Value>,
        succeeded: bool,
        policy_action: Option<&str>,
        receipt_id: Option<&str>,
        prompted: bool,
        approval_reuse_status: &str,
    ) -> EvidenceSubmission {
        self.submit_command_activity_impl(
            harness,
            event,
            payload,
            succeeded,
            policy_action,
            receipt_id,
            prompted,
            approval_reuse_status,
            false,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn submit_command_activity_impl(
        &self,
        harness: &str,
        event: &str,
        payload: &Map<String, Value>,
        succeeded: bool,
        policy_action: Option<&str>,
        receipt_id: Option<&str>,
        prompted: bool,
        approval_reuse_status: &str,
        legacy: bool,
    ) -> EvidenceSubmission {
        if event == "PreToolUse" && !is_guard_action(&json!(policy_action)) {
            return self.activity_refused(EvidenceSubmission::Terminal, legacy, false);
        }
        let snapshot = payload.clone();
        let mut encoded = Vec::new();
        if write_canonical_json_with_limit(
            &Value::Object(snapshot.clone()),
            &mut encoded,
            self.max_bytes,
            "payload too large",
        )
        .is_err()
        {
            return self.activity_refused(EvidenceSubmission::Terminal, legacy, true);
        }
        let correlation_probe = match self._derive_correlation(harness, event, &snapshot) {
            Ok(correlation) => correlation,
            Err(outcome) => return self.activity_refused(outcome, legacy, true),
        };
        let invocation_preview = self
            .deps
            .correlation
            .build_invocation_preview_from_payload(&snapshot)
            .ok()
            .flatten();
        let Some(record_id) = uuid4_hex() else {
            return self.activity_refused(EvidenceSubmission::Retryable, legacy, true);
        };
        let activity = CommandActivityRecord {
            record_id,
            harness: harness.to_string(),
            event: event.to_string(),
            correlation: correlation_probe,
            has_command: _payload_has_command(&snapshot),
            succeeded,
            payload_bytes: encoded.len(),
            attempts: 0,
            policy_action: policy_action.map(str::to_string),
            occurred_at: Some(utc_now_iso()),
            receipt_id: receipt_id.map(str::to_string),
            prompted,
            approval_reuse_status: approval_reuse_status.to_string(),
            invocation_preview,
        };
        // `_CommandActivityRecord.from_json(json.loads(record.serialized()))
        // is None: return False` (:179-180). The writer admits a record only
        // when its own serialized form parses back, so metadata the journal
        // would refuse on recovery -- an approval reuse that claims both a
        // prompt and an accepted reuse, a malformed receipt id, a policy
        // action on a post event -- is refused here, while the caller is
        // still there to see the submission did not take.
        let round_trip = serde_json::from_slice::<Value>(&activity.serialized());
        let Ok(Value::Object(parsed)) = round_trip else {
            return self.activity_refused(EvidenceSubmission::Terminal, legacy, false);
        };
        if _command_activity_record_from_json(&parsed).is_none() {
            return self.activity_refused(EvidenceSubmission::Terminal, legacy, false);
        }
        let record = EvidenceRecord::CommandActivity(activity);
        let mut state = self.lock_state();
        if state.stopping || !state.has_room(&record, self.max_records, self.max_bytes) {
            if legacy {
                state.dropped += 1;
            }
            state.degraded = true;
            return EvidenceSubmission::Retryable;
        }
        state.admitting += 1;
        state.admitting_bytes += record.payload_bytes();
        drop(state);
        let admission =
            self.deps
                .journal
                .admit_activity(&self.journal_path, &record, self.max_bytes);
        let mut state = self.lock_state();
        state.admitting -= 1;
        state.admitting_bytes -= record.payload_bytes();
        self.condition.1.notify_all();
        match admission {
            Ok(true) => {
                state.durable.insert(record.record_id(), record.clone());
            }
            Ok(false) => {
                state.pending_activities.insert(record.record_id());
            }
            Err(_) => {
                state.degraded = true;
                state.failures += 1;
                state.dropped += u64::from(legacy);
                return EvidenceSubmission::Retryable;
            }
        }
        state.queued_bytes += record.payload_bytes();
        state.records.push_back(record);
        state.accepted += 1;
        EvidenceSubmission::Accepted
    }

    /// `submit_composio_discovery` (:178-236).
    pub fn submit_composio_discovery(
        &self,
        harness: &str,
        tool_name: &str,
        payload: &Map<String, Value>,
    ) -> bool {
        self.submit_composio_discovery_impl(harness, tool_name, payload, true)
            == EvidenceSubmission::Accepted
    }

    /// A retained direct discovery may retry without submitting it twice.
    pub fn submit_composio_discovery_outcome(
        &self,
        harness: &str,
        tool_name: &str,
        payload: &Map<String, Value>,
    ) -> EvidenceSubmission {
        self.submit_composio_discovery_impl(harness, tool_name, payload, false)
    }

    fn submit_composio_discovery_impl(
        &self,
        harness: &str,
        tool_name: &str,
        payload: &Map<String, Value>,
        legacy: bool,
    ) -> EvidenceSubmission {
        let Some(source) = self.deps.composio.observed_mcp_tool(harness, tool_name) else {
            return EvidenceSubmission::NotApplicable;
        };
        let tool_response = payload.get("tool_response").cloned().unwrap_or(Value::Null);
        let Some(actions) = self
            .deps
            .composio
            .composio_discovered_actions(tool_name, &tool_response)
        else {
            return EvidenceSubmission::NotApplicable;
        };
        let proposals = self
            .deps
            .composio
            .composio_workflow_proposals(tool_name, &tool_response)
            .unwrap_or_default();
        let Some(record_id) = uuid4_hex() else {
            return self.activity_refused(EvidenceSubmission::Retryable, legacy, true);
        };
        let record = EvidenceRecord::McpDiscovery(McpDiscoveryRecord {
            record_id,
            // The record carries the canonical names the lookup resolved, not
            // the caller's spelling: replay re-runs that same lookup and drops
            // a record whose stored harness does not match what it returns.
            harness: source.harness.clone(),
            tool_name: source.qualified_name.clone(),
            occurred_at: utc_now_iso(),
            actions,
            proposals,
            payload_bytes: 0,
            attempts: 0,
        });
        let record = match &record {
            EvidenceRecord::McpDiscovery(inner) => {
                EvidenceRecord::McpDiscovery(McpDiscoveryRecord {
                    payload_bytes: inner.serialized().len(),
                    ..inner.clone()
                })
            }
            _ => unreachable!(),
        };
        let mut state = self.lock_state();
        if record.payload_bytes() > self.max_bytes {
            state.dropped += 1;
            state.degraded = true;
            return EvidenceSubmission::Terminal;
        }
        if state.stopping || !state.has_room(&record, self.max_records, self.max_bytes) {
            if legacy {
                state.dropped += 1;
            }
            state.degraded = true;
            return EvidenceSubmission::Retryable;
        }
        state.queued_bytes += record.payload_bytes();
        state.records.push_back(record);
        state.accepted += 1;
        self.condition.1.notify_one();
        EvidenceSubmission::Accepted
    }

    fn activity_refused(
        &self,
        outcome: EvidenceSubmission,
        legacy: bool,
        counted_before: bool,
    ) -> EvidenceSubmission {
        if (legacy && counted_before) || (!legacy && outcome == EvidenceSubmission::Terminal) {
            self.lock_state().dropped += 1;
        }
        outcome
    }

    /// `_derive_correlation` (:271-286) — cached install key with single
    /// reload retry on `(OSError, ValueError)`.
    fn _derive_correlation(
        &self,
        harness: &str,
        event: &str,
        payload: &Map<String, Value>,
    ) -> Result<Option<CorrelationHandle>, EvidenceSubmission> {
        let mut key_guard = self
            .correlation_key
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if key_guard.is_none() {
            *key_guard = self
                .deps
                .correlation
                .load_or_create_installation_correlation_key()
                .map_err(|_| EvidenceSubmission::Retryable)?;
        }
        let key_ref = key_guard.as_ref().ok_or(EvidenceSubmission::Retryable)?;
        match self
            .deps
            .correlation
            .derive_proven_request_correlation(harness, event, payload, key_ref)
        {
            Ok(handle) => Ok(handle),
            Err(err)
                if err.kind() == io::ErrorKind::InvalidInput
                    || err.kind() == io::ErrorKind::Other =>
            {
                *key_guard = self
                    .deps
                    .correlation
                    .load_or_create_installation_correlation_key()
                    .map_err(|_| EvidenceSubmission::Retryable)?;
                let key_ref = key_guard.as_ref().ok_or(EvidenceSubmission::Retryable)?;
                self.deps
                    .correlation
                    .derive_proven_request_correlation(harness, event, payload, key_ref)
                    .map_err(correlation_submission_error)
            }
            Err(err) => Err(correlation_submission_error(err)),
        }
    }
}
