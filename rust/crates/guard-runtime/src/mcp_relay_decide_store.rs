//! What the store holds for the saved lookups a relayed call names.
//!
//! The proxy reads saved policy rows, one-shot approvals and the cloud policy
//! bundle for every call (`policy_lookup_evidence`, `store_policy.py`). With
//! none of them, each lookup misses and the diagnostic has nothing to explain.
//! With saved rows the resident reads them itself, on one read-only snapshot,
//! with the integrity evidence the proxy would ship: the key and state the
//! daemon published, which the store must still hold. Remote
//! rows need no more evidence than the proxy ships: the lookup never serves a
//! cloud-sync or team-policy row and verifies no remote row's integrity. A
//! policy-bundle row this harness's lookups reach, an integrity state other
//! than the published one, a newer or unknown schema, and a store it cannot
//! read all defer the call. The audit events a lookup raises on the snapshot
//! are collected and written once the snapshot is released (`write_audit`).

use crate::local_store_read::{
    open_read_only_cached, schema_version, table_exists, CachedConnection, STORE_FILE_NAME,
    SUPPORTED_SCHEMA_VERSION,
};
use crate::policy_bundle_store_identities::cached_bundle_authority;
use crate::policy_decision_lookup_op::{write_audit_events, AuditEvent};
use crate::policy_store::policy_store_direct_lane::DirectLaneBinding;
use base64ct::{Base64UrlUnpadded, Encoding};
use rusqlite::{Connection, OptionalExtension};
use serde_json::{json, Value};
use std::cell::RefCell;
use std::path::Path;
use zeroize::Zeroizing;

pub(super) const STORE_UNREADABLE: &str = "mcp_relay_store_unreadable";
/// A store schema newer than this runtime reads, which the proxy of the same
/// release still serves.
pub(super) const STORE_NEWER: &str = "mcp_relay_store_newer";
/// The cached policy bundle's authority could not be read. The call is
/// refused; the session stays native.
pub(super) const SAVED_REMOTE: &str = "mcp_relay_saved_remote_policy";
/// The daemon published no integrity evidence the saved rows can be read
/// with, or the store holds another state. The call is refused; the session
/// stays native and the next call reads what the daemon republishes.
const SAVED_UNVERIFIABLE: &str = "mcp_relay_saved_policy_unverifiable";
/// The store was re-signed at a later generation than the daemon has
/// published so far: a write the daemon republishes within about a second.
pub(crate) const SAVED_REPUBLISHING: &str = "mcp_relay_saved_policy_republishing";
/// The audit events a lookup raised could not be written. The proxy's lookup
/// fails the same way when its own audit write does.
pub(super) const AUDIT_UNWRITTEN: &str = "mcp_relay_saved_audit_unwritten";
/// `REMOTE_POLICY_SOURCES` (`policy_integrity.py`).
const REMOTE_SOURCES_SQL: &str = "('cloud-sync', 'team-policy', 'policy-bundle', \
     'policy-bundle-canonical', 'cloud-signed-memory')";

/// The guard store, read-only, at a schema the resident reads; `None` when
/// there is no store yet, so nothing is saved. A connection an earlier call
/// kept for the same file is reused; the schema is still read every call.
pub(super) fn open(guard_home: &Path) -> Result<Option<CachedConnection>, &'static str> {
    let Some(connection) =
        open_read_only_cached(&guard_home.join(STORE_FILE_NAME)).map_err(|_| STORE_UNREADABLE)?
    else {
        return Ok(None);
    };
    match schema_version(&connection).map_err(|_| STORE_UNREADABLE)? {
        Some(version) if version <= SUPPORTED_SCHEMA_VERSION => Ok(Some(connection)),
        Some(_) => Err(STORE_NEWER),
        None => Err(STORE_UNREADABLE),
    }
}

/// The evidence `policy_lookup_evidence` ships for every lookup of one call,
/// on the snapshot the caller holds open.
pub(crate) struct Saved<'c> {
    pub(super) connection: &'c Connection,
    pub(super) store_path: String,
    pub(super) guard_home: String,
    pub(crate) now: String,
    /// A row from a local source: only then does the proxy ship the policy
    /// key and the refreshed integrity state.
    pub(super) has_local_policy: bool,
    pub(super) integrity_state: Value,
    pub(super) key_b64: Zeroizing<String>,
    pub(super) key_id: String,
    /// The decision identities the cached signed bundle authorizes; empty
    /// when no policy-bundle row can reach this call.
    pub(super) bundle_identities: Vec<Vec<Value>>,
    /// The validated bundle every lookup of this call matches Cloud
    /// exceptions against, read on the first lookup that needs it.
    pub(super) exception_bundle: guard_contracts::CloudExceptionBundle,
    /// The audit events this call's lookups raised, which the snapshot cannot
    /// take; the caller writes them once it holds a writable connection.
    pub(super) audit: RefCell<Vec<AuditEvent>>,
}

impl Saved<'_> {
    /// The audit events this call's lookups raised, in the order they ran.
    pub(super) fn into_audit(self) -> Vec<AuditEvent> {
        self.audit.into_inner()
    }
    /// Read the rows at the generation the relay's own remembered allow was
    /// just finalized at, when the daemon has not republished it yet. That
    /// write re-signed every local row at its generation, so the published
    /// one would read them all as a rollback. A published generation already
    /// past it is kept: a later write re-signed the rows again.
    pub(super) fn read_after_own_write(&mut self, generation: u64) {
        after_own_write(&mut self.integrity_state, generation);
    }
    /// Defer while a policy write's rows are signed past the generation read
    /// with: read now, each would be a rollback and the approval re-asked.
    pub(super) fn require_settled_rows(&self) -> Result<(), &'static str> {
        let Some(generation) = self
            .integrity_state
            .get("generation")
            .and_then(Value::as_u64)
        else {
            return Ok(());
        };
        let ahead = format!(
            "select 1 from policy_decisions where source not in {REMOTE_SOURCES_SQL} \
             and integrity_generation > {generation}"
        );
        let shape = Shape {
            connection: self.connection,
        };
        // A store whose rows carry no generation has none signed ahead.
        let signed = "select 1 from pragma_table_info('policy_decisions') \
                      where name = 'integrity_generation'";
        if !shape.any("policy_decisions", signed)? {
            return Ok(());
        }
        if shape.any("policy_decisions", &ahead)? {
            return Err(SAVED_REPUBLISHING);
        }
        Ok(())
    }
}

/// Raise a published integrity state to the generation the relay's own
/// remembered allow was finalized at, unless a later write already moved it
/// past that generation.
pub(super) fn after_own_write(state: &mut Value, generation: u64) {
    let published = state.get("generation").and_then(Value::as_u64);
    if published.is_none_or(|published| published < generation) {
        state["generation"] = Value::from(generation);
    }
}

/// `None` when the store holds no saved row, so every lookup misses; the
/// saved-row evidence when the resident reads the rows as the proxy would;
/// a defer code for every other store.
pub(crate) fn saved<'c>(
    connection: &'c Connection,
    binding: &DirectLaneBinding,
    guard_home: &str,
    harness: &str,
) -> Result<Option<Saved<'c>>, &'static str> {
    let now = utc_now().ok_or(SAVED_UNVERIFIABLE)?;
    saved_at(connection, binding, guard_home, harness, now)
}

/// The evidence for a readable store that holds no saved row: every lookup
/// misses, as the proxy's does, and no key or integrity state is shipped
/// because no local row needs one. The package leg still resolves its policy
/// from it; only a store that cannot be read has no package policy at all.
pub(crate) fn empty<'c>(
    connection: &'c Connection,
    guard_home: &str,
) -> Result<Saved<'c>, &'static str> {
    Ok(Saved {
        connection,
        store_path: Path::new(guard_home)
            .join(STORE_FILE_NAME)
            .to_string_lossy()
            .into_owned(),
        guard_home: guard_home.to_owned(),
        now: utc_now().ok_or(SAVED_UNVERIFIABLE)?,
        has_local_policy: false,
        integrity_state: Value::Null,
        key_b64: Zeroizing::new(String::new()),
        key_id: String::new(),
        bundle_identities: Vec::new(),
        exception_bundle: Default::default(),
        audit: RefCell::new(Vec::new()),
    })
}

/// `saved`, judged at the caller's `now`: the cached bundle is validated at
/// the same time the lookup is evaluated at.
pub(crate) fn saved_at<'c>(
    connection: &'c Connection,
    binding: &DirectLaneBinding,
    guard_home: &str,
    harness: &str,
    now: String,
) -> Result<Option<Saved<'c>>, &'static str> {
    let shape = Shape { connection };
    let has_local_policy = shape.any(
        "policy_decisions",
        &format!("select 1 from policy_decisions where source not in {REMOTE_SOURCES_SQL}"),
    )?;
    let has_local_once = shape.any(
        "guard_local_once_approvals",
        "select 1 from guard_local_once_approvals",
    )?;
    let has_remote_policy = shape.any(
        "policy_decisions",
        &format!("select 1 from policy_decisions where source in {REMOTE_SOURCES_SQL}"),
    )?;
    if !has_local_policy && !has_remote_policy && !has_local_once {
        return Ok(None);
    }
    let (integrity_state, key) = lookup_integrity(binding)?;
    match shape.stored_integrity_state()? {
        Some(stored) if stored == integrity_state => {}
        // The rows are read only against the published state; a store signed
        // ahead of it waits for the daemon's republish rather than being
        // read at a generation the daemon has not vouched for.
        Some(stored) if signed_ahead(&integrity_state, &stored) => return Err(SAVED_REPUBLISHING),
        _ => return Err(SAVED_UNVERIFIABLE),
    }
    // The lookup reads the bundle's decision identities only to keep or drop a
    // policy-bundle row, and it reaches a row bound to this harness or to every
    // harness: with none of those, the identities change nothing here. They
    // are derived last, so a store the resident cannot verify never pays for
    // the bundle's signature and payload checks.
    let bundle_identities = if shape.bundle_row_for(harness)? {
        cached_bundle_authority(connection, &now)
            .ok_or(SAVED_REMOTE)?
            .0
    } else {
        Vec::new()
    };
    Ok(Some(Saved {
        connection,
        store_path: Path::new(guard_home)
            .join(STORE_FILE_NAME)
            .to_string_lossy()
            .into_owned(),
        guard_home: guard_home.to_owned(),
        now,
        has_local_policy,
        integrity_state,
        key_b64: Zeroizing::new(Base64UrlUnpadded::encode_string(&key.key)),
        key_id: key.key_id.clone(),
        bundle_identities,
        exception_bundle: Default::default(),
        audit: RefCell::new(Vec::new()),
    }))
}

/// Write the audit events a call's lookups raised, in one transaction on the
/// writable store, once the read snapshot is released. Under a degraded state
/// these record each local row the lookup refused (`rule.ignored.local_integrity`),
/// as the proxy's lookup records them.
pub(super) fn write_audit(guard_home: &str, events: &[AuditEvent]) -> Result<(), &'static str> {
    if events.is_empty() {
        return Ok(());
    }
    let mut connection = super::claim::open_for_claim(guard_home)?;
    let transaction = connection
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .map_err(|_| AUDIT_UNWRITTEN)?;
    write_audit_events(&transaction, events).map_err(|_| AUDIT_UNWRITTEN)?;
    transaction.commit().map_err(|_| AUDIT_UNWRITTEN)
}

/// The integrity state and key a saved lookup reads with, as the proxy's
/// lookup evidence carries them (`policy_lookup_evidence`): the state the
/// daemon refreshed, protected or degraded, and the key that state names.
/// The lookup itself judges a degraded state, exactly as it does for the
/// proxy, and the audit events it raises for refused local rows are written
/// after the snapshot (`write_audit`). A claim procures the
/// same evidence (`_claim_integrity_evidence`), so the claim and the package
/// spend read with it too.
/// Without a key, with a state that names another key, or with no published
/// generation, the saved rows cannot be verified, so the call is refused.
pub(crate) fn lookup_integrity(
    binding: &DirectLaneBinding,
) -> Result<
    (
        Value,
        &crate::policy_store::policy_store_direct_lane::DirectLaneIntegrityKey,
    ),
    &'static str,
> {
    let (Some(state), Some(key)) = (
        binding.policy_integrity_state.as_ref(),
        binding.integrity_key.as_ref(),
    ) else {
        return Err(SAVED_UNVERIFIABLE);
    };
    // Without a published generation the row verifier has no rollback floor,
    // so an older, correctly signed local allow would still verify.
    if state.enforcement != "enforce"
        || state.generation.is_none()
        || state.key_id.as_deref() != Some(key.key_id.as_str())
    {
        return Err(SAVED_UNVERIFIABLE);
    }
    let state = serde_json::to_value(state).map_err(|_| SAVED_UNVERIFIABLE)?;
    Ok((state, key))
}

/// Verify saved local rows with protected semantics even when the published
/// state is degraded. The key and generation remain the daemon's published
/// values, while unsigned rows are never accepted as an allow.
pub(crate) fn verification_state(state: &Value) -> Value {
    let mut state = state.clone();
    if let Some(fields) = state.as_object_mut() {
        fields.insert("mode".to_owned(), Value::String("protected".to_owned()));
    }
    state
}

/// The integrity state and key the daemon published, when they are the
/// protected, enforced, cut-over state its key signs. The relay's lookups and
/// claims read with `lookup_integrity`; the Codex live-authority evidence
/// still asks for the protected state.
pub(crate) fn published_integrity(
    binding: &DirectLaneBinding,
) -> Result<
    (
        Value,
        &crate::policy_store::policy_store_direct_lane::DirectLaneIntegrityKey,
    ),
    &'static str,
> {
    let (Some(state), Some(key)) = (
        binding.policy_integrity_state.as_ref(),
        binding.integrity_key.as_ref(),
    ) else {
        return Err(SAVED_UNVERIFIABLE);
    };
    if state.enforcement != "enforce"
        || state.mode != "protected"
        || !state.cutover_complete
        || !state.degraded_reasons.is_empty()
        || state.generation.is_none()
        || state.key_id.as_deref() != Some(key.key_id.as_str())
    {
        return Err(SAVED_UNVERIFIABLE);
    }
    let state = serde_json::to_value(state).map_err(|_| SAVED_UNVERIFIABLE)?;
    Ok((state, key))
}

/// `_canonical_utc_timestamp(_now())`.
pub(super) fn utc_now() -> Option<String> {
    let micros = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?
        .as_micros();
    let now =
        crate::policy_bundle_time::micros_to_utc_isoformat(i64::try_from(micros).ok()?, "+00:00")?;
    guard_contracts::canonical_utc_timestamp(&now)
}

struct Shape<'c> {
    connection: &'c Connection,
}

impl Shape<'_> {
    /// Whether `table` exists and `query` finds a row in it.
    fn any(&self, table: &str, query: &str) -> Result<bool, &'static str> {
        if !table_exists(self.connection, table).map_err(|_| STORE_UNREADABLE)? {
            return Ok(false);
        }
        self.connection
            .prepare_cached(&format!("{query} limit 1"))
            .and_then(|mut statement| statement.query_row([], |_| Ok(())))
            .optional()
            .map(|found| found.is_some())
            .map_err(|_| STORE_UNREADABLE)
    }

    /// Whether a `policy-bundle` row is bound to `harness` or to every
    /// harness, the two selectors every lookup of this harness binds
    /// (`bounded_non_consuming_policy_rows`). A row bound to another harness
    /// is read by no lookup here, keep it or drop it.
    fn bundle_row_for(&self, harness: &str) -> Result<bool, &'static str> {
        if !table_exists(self.connection, "policy_decisions").map_err(|_| STORE_UNREADABLE)? {
            return Ok(false);
        }
        self.connection
            .prepare_cached(
                "select 1 from policy_decisions where source = 'policy-bundle' \
                 and harness in (?1, '*') limit 1",
            )
            .and_then(|mut statement| statement.query_row([harness], |_| Ok(())))
            .optional()
            .map(|found| found.is_some())
            .map_err(|_| STORE_UNREADABLE)
    }

    fn stored_integrity_state(&self) -> Result<Option<Value>, &'static str> {
        if !table_exists(self.connection, "sync_state").map_err(|_| STORE_UNREADABLE)? {
            return Ok(None);
        }
        let stored: Option<String> = self
            .connection
            .query_row(
                "select payload_json from sync_state where state_key = 'policy_integrity'",
                [],
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| STORE_UNREADABLE)?;
        Ok(stored.and_then(|text| serde_json::from_str(&text).ok()))
    }
}

impl Saved<'_> {
    /// `policy_decision_lookup_request` for one non-consuming probe.
    pub(crate) fn lookup_request(
        &self,
        probe: &Probe<'_>,
    ) -> guard_contracts::PolicyDecisionLookupRequestV1 {
        let policy_key = self.has_local_policy;
        let identities = self.bundle_identities.clone();
        guard_contracts::PolicyDecisionLookupRequestV1 {
            schema: guard_contracts::POLICY_DECISION_LOOKUP_REQUEST_SCHEMA.to_owned(),
            request_id: String::new(),
            store_path: self.store_path.clone(),
            guard_home: self.guard_home.clone(),
            harness: probe.harness.to_owned(),
            artifact_id: Some(probe.artifact_id.to_owned()),
            artifact_hash: probe.artifact_hash.map(str::to_owned),
            workspace: probe.workspace.map(str::to_owned),
            publisher: probe.publisher.map(str::to_owned),
            now: self.now.clone(),
            runtime_exact_match_context: probe.exact_match_context.map(str::to_owned),
            consume_one_shot: false,
            local_once_only: false,
            integrity_state: Some(if policy_key {
                verification_state(&self.integrity_state)
            } else {
                json!({})
            }),
            integrity_key_b64: policy_key.then(|| self.key_b64.to_string()),
            integrity_key_id: policy_key.then(|| self.key_id.clone()),
            local_once_integrity_key_b64: Some(self.key_b64.to_string()),
            local_once_integrity_key_id: Some(self.key_id.clone()),
            policy_bundle_decision_identities: (!identities.is_empty()).then_some(identities),
            exception_workspace: probe.exception_workspace.map(str::to_owned),
            cloud_exception_bundle: self.exception_bundle.clone(),
            probe_groups: None,
            portable_workspace: None,
            evidence_binding: None,
        }
    }

    /// The evidence `approval_reuse_diagnostic` procures for the rows the
    /// resident names.
    pub(super) fn diagnostic_evidence(
        &self,
        policy: bool,
        local_once: bool,
    ) -> guard_contracts::ApprovalReuseDiagnosticEvidenceV1 {
        let key = || Some(self.key_b64.to_string());
        let key_id = || Some(self.key_id.clone());
        let mut evidence = guard_contracts::ApprovalReuseDiagnosticEvidenceV1::default();
        if policy {
            evidence.integrity_state = Some(self.integrity_state.clone());
            evidence.integrity_key_b64 = key();
            evidence.integrity_key_id = key_id();
        }
        if local_once {
            evidence.local_once_integrity_key_b64 = key();
            evidence.local_once_integrity_key_id = key_id();
        }
        evidence
    }
}

/// One probe's selectors.
pub(crate) struct Probe<'a> {
    pub(crate) harness: &'a str,
    pub(crate) artifact_id: &'a str,
    pub(crate) artifact_hash: Option<&'a str>,
    pub(crate) workspace: Option<&'a str>,
    pub(crate) publisher: Option<&'a str>,
    pub(crate) exact_match_context: Option<&'a str>,
    /// The checkout a portable probe stands for, which Cloud exceptions name.
    pub(crate) exception_workspace: Option<&'a str>,
}

/// `stored` names a later generation of the same integrity state as
/// `published`: every other field equal, and its generation higher.
fn signed_ahead(published: &Value, stored: &Value) -> bool {
    let (Some(published), Some(stored)) = (published.as_object(), stored.as_object()) else {
        return false;
    };
    let generation =
        |state: &serde_json::Map<String, Value>| state.get("generation").and_then(Value::as_u64);
    let (Some(old), Some(new)) = (generation(published), generation(stored)) else {
        return false;
    };
    new > old
        && published.len() == stored.len()
        && published
            .iter()
            .all(|(field, value)| field == "generation" || stored.get(field) == Some(value))
}
