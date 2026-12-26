//! `GuardStore` — resident op owning request-path persistence over
//! `guard.db`. Each call opens the store (reusing a kept connection to the
//! same file), applies the same connection pragmas
//! as the Python store, runs one method in a single SQLite transaction,
//! finalizes trigger-written outbox payload hashes, commits, and reports the
//! outbox generation when rows changed.
//!
//! Process-local concerns (the storage-access lock, wake notification,
//! permission repair, fatal-store recovery, wall-clock timestamps) stay with
//! the caller, which passes every timestamp in the request.

use std::path::Path;
use std::time::{Duration, Instant};

use guard_contracts::{
    GuardStoreRequestV1, GuardStoreResultV1, GUARD_STORE_MAX_REQUEST_BYTES,
    GUARD_STORE_REQUEST_SCHEMA, GUARD_STORE_RESULT_SCHEMA,
};
use guard_policy_snapshot::digest_bytes;
use rusqlite::Connection;
use serde_json::{json, Value};

use super::context_digest_json::write_canonical_json_with_limit;
use crate::guard_store_approval_backfill;
use crate::guard_store_args::Args;
use crate::guard_store_connect as connect;
use crate::guard_store_db::{exec, query_all, query_one, text, StoreError, StoreResult};
use crate::guard_store_native_review_queue as native_review_queue;
use crate::guard_store_op_dispatch::dispatch;
use crate::guard_store_op_kind::{method_kind, Kind};
use crate::guard_store_outbox_identity::payload_digest;
use crate::guard_store_receipt_rollups as receipt_rollups;

pub(crate) const MAX_BUSY_TIMEOUT_MS: u64 = 600_000;
const CACHE_SIZE_KIB: i64 = 256 * 1024;
const MMAP_SIZE_BYTES: i64 = 1024 * 1024 * 1024;

/// The digest never covers policy-integrity key bytes: a reply, log or
/// diagnostic that carries the digest reveals nothing about the key. The
/// caller drops the same arguments before computing its own digest, exactly as
/// the policy-integrity rows request does.
const UNDIGESTED_ARGS: [&str; 1] = ["integrity_key_b64"];

pub(crate) fn request_digest(request: &GuardStoreRequestV1) -> Result<String, &'static str> {
    let mut material = serde_json::to_value(request).map_err(|_| "native_guard_store_invalid")?;
    let is_pause_effect =
        material.get("method").and_then(Value::as_str) == Some("hook_review_pause_effect");
    if let Some(args) = material.get_mut("args").and_then(Value::as_object_mut) {
        for field in UNDIGESTED_ARGS {
            args.remove(field);
        }
        if is_pause_effect {
            if let Some(nested) = args.get_mut("args").and_then(Value::as_object_mut) {
                for field in UNDIGESTED_ARGS {
                    nested.remove(field);
                }
            }
        }
    }
    let mut bytes = Vec::new();
    write_canonical_json_with_limit(&material, &mut bytes, GUARD_STORE_MAX_REQUEST_BYTES)
        .map_err(|_| "native_guard_store_request_too_large")?;
    Ok(format!("sha256:{}", digest_bytes(&bytes)))
}

#[cfg(test)]
pub(crate) fn evaluate_guard_store_request(
    request: &GuardStoreRequestV1,
) -> Result<Vec<u8>, String> {
    evaluate_guard_store_request_with_owner(request, None)
}

pub(crate) fn evaluate_guard_store_request_with_owner(
    request: &GuardStoreRequestV1,
    owner: Option<&crate::policy_store::PolicySnapshotStore>,
) -> Result<Vec<u8>, String> {
    // The size check runs first so a request this op rejects never writes.
    let request_sha256 = request_digest(request).map_err(str::to_owned)?;
    let outcome = match owner {
        Some(owner) => evaluate_with_owner(request, Some(owner)),
        None => evaluate(request),
    };
    encode_outcome(request, request_sha256, outcome)
}

/// Answer a read inside a transaction that is always rolled back.
///
/// For a read another install's resident does not know (see
/// `managed_resident_store_fallback`). Anything the read would write on the
/// store connection, such as a pending rollup rebuild or an expired pairing,
/// is discarded, and the outbox is never finalized, so the call leaves the
/// store as it found it. Methods outside `answerable_in_isolation` are refused.
pub(crate) fn evaluate_isolated_read(request: &GuardStoreRequestV1) -> Result<Vec<u8>, String> {
    let request_sha256 = request_digest(request).map_err(str::to_owned)?;
    let outcome = if crate::guard_store_op_kind::answerable_in_isolation(&request.method) {
        evaluate_mode(request, None, &mut false, true, true)
    } else {
        Err(StoreError::Invalid("native_guard_store_method_unknown"))
    };
    encode_outcome(request, request_sha256, outcome)
}

fn encode_outcome(
    request: &GuardStoreRequestV1,
    request_sha256: String,
    outcome: StoreResult<(Value, Option<i64>)>,
) -> Result<Vec<u8>, String> {
    let (status, code, payload, generation) = match outcome {
        Ok((payload, generation)) => ("ok".to_owned(), "ok".to_owned(), Some(payload), generation),
        Err(error) => {
            let payload = Some(json!({ "message": error.message() }));
            ("error".to_owned(), error.code().to_owned(), payload, None)
        }
    };
    crate::encode_response(&GuardStoreResultV1 {
        schema: GUARD_STORE_RESULT_SCHEMA.to_owned(),
        request_id: request.request_id.clone(),
        request_sha256,
        status,
        code,
        payload,
        outbox_generation: generation,
    })
}

pub(crate) fn evaluate(request: &GuardStoreRequestV1) -> StoreResult<(Value, Option<i64>)> {
    evaluate_with_owner(request, None)
}

/// Settle what the call staged for after its commit: the approval backfill
/// mark and the shell shim's host receipts, kept only when `committed`.
fn settle_staged(committed: bool) {
    guard_store_approval_backfill::settle(committed);
    #[cfg(unix)]
    crate::shell_receipt::settle(committed);
}

/// Run one call and say whether its write committed, even when it fails.
///
/// The outbox generation is read after the commit, so a call can fail with its
/// write already durable; a caller that retries failed writes elsewhere must
/// not retry that one.
pub(crate) fn evaluate_committing(request: &GuardStoreRequestV1) -> (StoreResult<Value>, bool) {
    let mut committed = false;
    let outcome = evaluate_tracked(request, None, &mut committed, true);
    (outcome.map(|(payload, _)| payload), committed)
}

/// Run a live-resume claim and report its committed payload without the
/// post-commit outbox read. The spend is durable once it commits; the
/// generation read that follows can fail without undoing it, so the bridge
/// resumes on the committed spend instead of keeping a deny that burns the
/// approval the identical retry can no longer use.
pub(crate) fn evaluate_claim(request: &GuardStoreRequestV1) -> (StoreResult<Value>, bool) {
    let mut committed = false;
    let outcome = evaluate_tracked(request, None, &mut committed, false);
    (outcome.map(|(payload, _)| payload), committed)
}

fn evaluate_with_owner(
    request: &GuardStoreRequestV1,
    owner: Option<&crate::policy_store::PolicySnapshotStore>,
) -> StoreResult<(Value, Option<i64>)> {
    evaluate_tracked(request, owner, &mut false, true)
}

fn evaluate_tracked(
    request: &GuardStoreRequestV1,
    owner: Option<&crate::policy_store::PolicySnapshotStore>,
    committed_write: &mut bool,
    report_generation: bool,
) -> StoreResult<(Value, Option<i64>)> {
    evaluate_mode(request, owner, committed_write, false, report_generation)
}

fn evaluate_mode(
    request: &GuardStoreRequestV1,
    owner: Option<&crate::policy_store::PolicySnapshotStore>,
    committed_write: &mut bool,
    isolated: bool,
    report_generation: bool,
) -> StoreResult<(Value, Option<i64>)> {
    let invalid = |code| Err(StoreError::Invalid(code));
    if request.schema != GUARD_STORE_REQUEST_SCHEMA {
        return invalid("native_guard_store_schema_mismatch");
    }
    if request.request_id.is_empty()
        || request.source.is_empty()
        || !(1..=MAX_BUSY_TIMEOUT_MS).contains(&request.busy_timeout_ms)
    {
        return invalid("native_guard_store_invalid");
    }
    let path =
        crate::local_store_read::require_store_path(&request.store_path, &request.guard_home)
            .map_err(|_| StoreError::Invalid("native_guard_store_path_invalid"))?;
    // A paused review's effect carries the existing store method and its
    // already-shaped arguments. Rust unwraps that handoff before choosing the
    // transaction kind, so queueing, claim/settle and outbox finalization keep
    // the same deadline and commit fences as direct store callers.
    let started = Instant::now();
    let effect = if request.method == crate::hook_review_pause_effect_op::METHOD {
        Some(
            crate::hook_review_pause_effect_op::store_effect(&request.args)
                .map_err(StoreError::Invalid)?,
        )
    } else {
        None
    };
    let selected_method = effect
        .as_ref()
        .map_or(request.method.as_str(), |effect| effect.method);
    let selected_args = effect.as_ref().map_or(&request.args, |effect| effect.args);
    let terminal_selection = if selected_method == "settle_native_review_reuse" {
        crate::hook_review_reuse_completion::selection_args(selected_args)?
    } else {
        None
    };
    let (selected_method, selected_args) = terminal_selection
        .as_ref()
        .map_or((selected_method, selected_args), |args| {
            (crate::hook_review_reuse_completion::SELECTION_METHOD, args)
        });
    if crate::native_admitted_call::declines(selected_method, selected_args) {
        return Ok((Value::Bool(false), None));
    }
    let delegated = [
        native_review_queue::METHOD,
        native_review_queue::BOUND_BASH_METHOD,
    ]
    .contains(&selected_method)
    .then(|| {
        let budget_ms = request.busy_timeout_ms;
        native_review_queue::delegate_with_request_id(
            selected_method,
            selected_args,
            owner,
            budget_ms,
            Some(&request.request_id),
            |ask, budget_ms| ask.lookup(request, budget_ms),
        )
    })
    .transpose()?;
    // The caller's deadline covers the whole call, so the write waits for the
    // lock only as long as the hint left it. With nothing left a contended
    // write fails at once rather than commit after the caller gave up.
    let busy_timeout_ms = if delegated.is_some() {
        let spent = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        request.busy_timeout_ms.saturating_sub(spent).max(1)
    } else {
        request.busy_timeout_ms
    };
    let (method, request_args) = match &delegated {
        Some(delegated) => (delegated.method, &delegated.args),
        None => (selected_method, selected_args),
    };
    let kind = match method_kind(method) {
        Some(kind) => kind,
        None => return invalid("native_guard_store_method_unknown"),
    };
    // A waiting Codex hook's live wait is built before the store opens its
    // write: proving the bridge process live can spawn `ps`.
    let prepared =
        crate::codex_live_wait_build::prepare(method, request_args, Path::new(&request.guard_home));
    // A warm call reuses a kept connection: reopening parsed the whole schema
    // on every call (see `guard_store_write_cache`).
    let mut connection = crate::guard_store_write_cache::open_read_write_cached(&path)?;
    connection.busy_timeout(Duration::from_millis(busy_timeout_ms))?;
    apply_pragmas(&mut connection)?;
    // A total read only writes for the one-time rebuild a migration requests;
    // every other call stays lock-free.
    let args = Args(prepared.as_ref().unwrap_or(request_args));
    // A retry's block check alone writes nothing: it keeps the lock-free read
    // the separate block lookup had. A receipt redaction check or outbox
    // binding refresh that would change nothing is also a read.
    // The no-op check is the whole call: it is not dispatched, so a marker a
    // concurrent writer changes in between is left to the next sync's check
    // rather than written outside a transaction.
    let skipped_payload = match method {
        crate::hook_review_reuse_completion::SELECTION_METHOD => {
            crate::hook_review_reuse_completion::read_only_selection(&connection, &args)?
        }
        "receipt_redaction_bookkeeping"
            if crate::guard_store_receipt_redaction::is_noop(&connection, &args)? =>
        {
            Some(Value::Null)
        }
        "refresh_review_event_outbox_binding"
            if crate::guard_store_outbox_binding::refresh_is_noop(
                &connection,
                &request.source,
                None,
            )? =>
        {
            Some(json!(0))
        }
        "refresh_review_event_outbox_binding_for_identity" => {
            let supplied = crate::guard_store_outbox_binding::normalized_binding([
                args.str("oauth_subject_hash")?,
                args.str("workspace_id")?,
                args.str("machine_id")?,
                args.str("machine_installation_id")?,
            ])?;
            crate::guard_store_outbox_binding::refresh_is_noop(
                &connection,
                &request.source,
                Some(&supplied),
            )?
            .then(|| json!(0))
        }
        _ => None,
    };
    let kind = if (method == "settle_native_review_reuse" && !args.flag("spend")?)
        || skipped_payload.is_some()
    {
        Kind::Read
    } else if (method == "count_receipts"
        && kind == Kind::Read
        && receipt_rollups::rebuild_pending(&connection)?)
        || (connect::is_state_read(method) && connect::read_persists_expiry(&connection, &args)?)
    {
        Kind::Write
    } else {
        kind
    };
    // An isolated read runs whatever it would have written inside a
    // transaction that is rolled back below.
    let kind = if isolated { Kind::Snapshot } else { kind };
    let writes = kind == Kind::Write;
    let initial_changes = connection.total_changes();
    match kind {
        Kind::Write => connection.execute_batch("BEGIN IMMEDIATE")?,
        Kind::Snapshot => connection.execute_batch("BEGIN")?,
        Kind::Read => {}
    }
    settle_staged(false);
    let outcome = if let Some(payload) = skipped_payload {
        Ok(payload)
    } else {
        dispatch(&connection, request, method, &args, owner)
    };
    // Codex completion owns an inner transaction. Its resume or outbox read
    // can fail after that transaction commits. A change count can also include
    // a rollback, so treat a changed connection as unsafe to retry.
    if matches!(
        method,
        "complete_codex_live_decision" | "complete_codex_live_review"
    ) && connection.total_changes() > initial_changes
    {
        *committed_write = true;
    }
    let mut payload = match outcome {
        Ok(payload) => payload,
        Err(error) => {
            if kind != Kind::Read {
                let _ = connection.execute_batch("ROLLBACK");
            }
            settle_staged(false);
            return Err(error);
        }
    };
    // A connector-setup review's context is kept in the write that stored it.
    if let (Some(delegated), Kind::Write) = (&delegated, kind) {
        if let Some(code) = delegated.record_connector_context(&connection, &payload) {
            if let Some(reply) = payload.as_object_mut() {
                reply.insert("connector_context_error".to_owned(), Value::from(code));
            }
        }
    }
    if kind == Kind::Snapshot {
        settle_staged(false);
        connection.execute_batch("ROLLBACK")?;
    } else {
        let committed = finalize_and_commit(&connection, writes);
        settle_staged(committed.is_ok());
        committed?;
        *committed_write |= writes;
    }
    let generation =
        (report_generation && !isolated && connection.total_changes() > initial_changes)
            .then(|| outbox_generation(&connection))
            .transpose()?;
    // A paused review's hook response is rendered once its row is stored.
    let payload = match &delegated {
        Some(delegated) => {
            // A review queued for the user counts against its session's provider cap, whichever
            // route queued it.
            if *committed_write && payload.get("row").is_some() {
                let (session, call, reason_code) = &delegated.shown;
                crate::mcp_tool_policy_provider::hook::count_shown(
                    session.as_deref(),
                    call.as_deref(),
                    reason_code.as_deref(),
                );
                if let Some(live) = &delegated.live {
                    live.asked_by_daemon();
                }
            }
            if let Some((request_id, name)) = delegated.connector_notice(&payload) {
                crate::hook_direct_evidence::notice::raise_connector(
                    &request.guard_home,
                    &request.source,
                    request_id,
                    name,
                );
            }
            delegated.with_response(payload, &request.guard_home)
        }
        None => payload,
    };
    Ok((payload, generation))
}

fn apply_pragmas(
    connection: &mut crate::guard_store_write_cache::CachedConnection,
) -> StoreResult<()> {
    let state = *connection.pragmas_mut();
    if !state.wal_synchronous_applied {
        let journal: String =
            connection.pragma_query_value(None, "journal_mode", |row| row.get(0))?;
        if journal.eq_ignore_ascii_case("wal") {
            connection.execute_batch("pragma synchronous=NORMAL")?;
            connection.pragmas_mut().wal_synchronous_applied = true;
        }
    }
    if !state.base_applied {
        connection.execute_batch(&format!(
            "pragma cache_size=-{CACHE_SIZE_KIB}; pragma mmap_size={MMAP_SIZE_BYTES};"
        ))?;
        connection.pragmas_mut().base_applied = true;
    }
    Ok(())
}

/// Finalize empty trigger-written payload digests, then commit.
fn finalize_and_commit(connection: &Connection, in_transaction: bool) -> StoreResult<()> {
    let pending = query_one(
        connection,
        "select 1 as present from guard_review_outbox_events where payload_hash = '' limit 1",
        &[],
    )?
    .is_some();
    if pending && !in_transaction {
        connection.execute_batch("BEGIN IMMEDIATE")?;
    }
    if pending {
        finalize_payload_hashes(connection)?;
    }
    if in_transaction || pending {
        connection.execute_batch("COMMIT")?;
    }
    Ok(())
}

fn finalize_payload_hashes(connection: &Connection) -> StoreResult<()> {
    let null = Value::Null;
    let rows = query_all(
        connection,
        "select stream_sequence, payload_json, oauth_source, oauth_subject_hash, \
         workspace_id, machine_id, machine_installation_id \
         from guard_review_outbox_events where payload_hash = ''",
        &[],
    )?;
    for row in &rows {
        let field = |name: &str| row.get(name).unwrap_or(&null);
        let digest = payload_digest(
            text(row, "payload_json"),
            [
                field("oauth_source"),
                field("oauth_subject_hash"),
                field("workspace_id"),
                field("machine_id"),
                field("machine_installation_id"),
            ],
        );
        exec(
            connection,
            "update guard_review_outbox_events set payload_hash = ? where stream_sequence = ?",
            &[Value::from(digest), field("stream_sequence").clone()],
        )?;
    }
    Ok(())
}

pub(crate) fn outbox_generation(connection: &Connection) -> StoreResult<i64> {
    let table = query_one(
        connection,
        "select 1 as present from sqlite_master \
         where type = 'table' and name = 'guard_review_outbox_wake_state'",
        &[],
    )?;
    if table.is_none() {
        return Ok(0);
    }
    Ok(query_one(
        connection,
        "select generation from guard_review_outbox_wake_state where singleton = 1",
        &[],
    )?
    .map_or(0, |row| crate::guard_store_db::int(&row, "generation")))
}

#[cfg(test)]
pub(crate) fn method_is_snapshot_for_test(method: &str) -> bool {
    method_kind(method) == Some(Kind::Snapshot)
}

#[cfg(test)]
mod request_digest_tests {
    use super::request_digest;
    use guard_contracts::{GuardStoreRequestV1, GUARD_STORE_REQUEST_SCHEMA};
    use serde_json::{json, Value};

    fn request(method: &str, args: Value) -> GuardStoreRequestV1 {
        serde_json::from_value(json!({
            "schema": GUARD_STORE_REQUEST_SCHEMA,
            "request_id": "digest",
            "store_path": "/guard-home/guard.db",
            "guard_home": "/guard-home",
            "method": method,
            "source": "guard",
            "busy_timeout_ms": 5000,
            "args": args,
        }))
        .expect("valid GuardStore request")
    }

    #[test]
    fn integrity_key_digest_is_ignored_inside_pause_effect_envelope() {
        let base = request(
            "hook_review_pause_effect",
            json!({
                "action": "saved_decision",
                "method": "record_native_review_admission",
                "args": {"integrity_key_id": "key-1", "integrity_key_b64": "c2VjcmV0"},
            }),
        );
        let other = request(
            "hook_review_pause_effect",
            json!({
                "action": "saved_decision",
                "method": "record_native_review_admission",
                "args": {"integrity_key_id": "key-1", "integrity_key_b64": "ZGlmZmVyZW50"},
            }),
        );
        assert_eq!(request_digest(&base), request_digest(&other));
    }
}
