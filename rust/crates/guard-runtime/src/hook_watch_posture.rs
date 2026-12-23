//! Whether a harness is in Watch, proven from the signed files the daemon
//! leaves behind, for a hook bridge whose daemon did not answer.
//!
//! A bridge that cannot reach the daemon denies the call, because it cannot
//! know what Guard would have decided. Under Watch that denial is wrong: with
//! the daemon up, a Watch harness only records, so a dead daemon stopped
//! calls that a live one would have let through. The bridge asks this module
//! first and continues the call only when the posture is proven.
//!
//! The proof is what the daemon itself reads when it answers. The ACKed
//! policy snapshot in `policy-snapshot-v3.json` must carry a valid integrity
//! MAC under the private verifier key, and the per-harness overrides in
//! `harness-postures-v1.json` must carry the sidecar MAC under the same key
//! and name the same generation and policy digest. A harness is in Watch when
//! its override is `watch`, or when it has no override and the snapshot mode
//! is `observe`, as `recording_only_for_binding` decides. The sidecar is
//! required even when there are no overrides: the snapshot is saved before
//! the sidecar, so a snapshot without one may be a publish that stopped
//! between the two writes, and the overrides it was meant to carry are
//! unknown. Anything missing, unreadable, malformed or unauthenticated proves
//! nothing, so the bridge keeps denying.
//!
//! The snapshot's expiry is not checked. It bounds how long the daemon may
//! enforce a policy it has not refreshed; here the question is only which
//! posture the user last chose. A posture the user changes is signed into a
//! new sidecar by the next publish, which also takes a new generation, so a
//! publish that stops before the sidecar is written leaves a sidecar for the
//! old generation that proves nothing. Watch also ends on its own: the
//! daemon turns it back to Protected at the auto-revert deadline, and cannot
//! while it is down. The sidecar therefore signs each Watch deadline, and
//! Watch is proven only while the bridge clock is before it.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use guard_policy_snapshot::{integrity_mac, verifier_key_id, PolicySnapshotV3};
use serde::Deserialize;
use serde_json::Value;

use crate::daemon_policy_authority::hmac_sha256_raw;
use crate::policy_store::{persist_private_bytes, read_private_file, read_verifier_key};

const STATE_DIRECTORY: &str = "native-runtime";
const AUTHORITY_FILE_NAME: &str = "policy-snapshot-v3.json";
const AUTHORITY_SCHEMA: &str = "guard-policy-snapshot-authority.v3";
const AUTHORITY_MAX_BYTES: u64 =
    guard_policy_snapshot::POLICY_SNAPSHOT_MAX_BYTES as u64 + 16 * 1024;
const SIDECAR_FILE_NAME: &str = "harness-postures-v1.json";
const SIDECAR_SCHEMA: &str = "guard-harness-postures.v2";
const SIDECAR_DOMAIN: &[u8] = b"hol-guard/harness-postures/v2\0";
const SIDECAR_MAX_BYTES: u64 = 16 * 1024;
pub(crate) const ACKED_BINDING_COMMAND: &str = "policy-snapshot-acked-binding";
pub(crate) const ACKED_BINDING_FEATURE: &str = "native-policy-snapshot-acked-binding-v1";
pub(crate) const VAULT_ACKED_BINDING_COMMAND: &str = "policy-snapshot-acked-binding-vault";
pub(crate) const VAULT_ACKED_BINDING_FEATURE: &str =
    "native-policy-snapshot-acked-binding-vault-v1";
pub(crate) const POSTURE_COMMIT_COMMAND: &str = "policy-snapshot-commit-postures";
pub(crate) const POSTURE_COMMIT_FEATURE: &str = "native-policy-snapshot-commit-postures-v1";
pub(crate) const POSTURE_RETIREMENT_PLAN_COMMAND: &str = "policy-snapshot-plan-posture-retirement";
pub(crate) const POSTURE_RETIREMENT_PLAN_FEATURE: &str =
    "native-policy-snapshot-plan-posture-retirement-v1";
pub(crate) const POSTURE_RESIDENT_CONFIRMATION_FEATURE: &str =
    "native-policy-snapshot-resident-confirmation-v1";

#[path = "policy_snapshot_resident_confirmation.rs"]
pub(crate) mod resident_confirmation;
const POSTURES: [&str; 3] = ["protected", "extra_careful", "watch"];
const WATCH: &str = "watch";
const OBSERVE_MODE: &str = "observe";

/// `harness-postures-v1.json` as `write_harness_postures_sidecar` writes it.
#[derive(Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Sidecar {
    pub(crate) schema: String,
    pub(crate) generation: u64,
    pub(crate) policy_digest: String,
    pub(crate) harness_postures: BTreeMap<String, String>,
    /// When each harness Watch override reverts, in epoch microseconds. A
    /// Watch override with no entry has no revert date (auto-revert is off
    /// or Watch was never stamped), so the daemon would not end it either.
    pub(crate) harness_watch_ends_at_us: BTreeMap<String, u64>,
    /// When the machine-wide Watch reverts, in epoch microseconds.
    pub(crate) watch_ends_at_us: Option<u64>,
    pub(crate) mac: String,
}

/// The posture fields a publisher intends to commit after the snapshot ACK.
#[derive(Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PublicationPostures {
    harness_postures: BTreeMap<String, String>,
    harness_watch_ends_at_us: BTreeMap<String, i64>,
    watch_ends_at_us: Option<i64>,
}

impl PublicationPostures {
    /// Vacate the previous sidecar's generation before changing its postures.
    /// If publication stops between the two writes, it then cannot prove Watch.
    pub(crate) fn generation_to_retire(&self, guard_home: &Path) -> Option<u64> {
        let bytes = read_posture_bytes(guard_home, &guard_home.join(STATE_DIRECTORY))?;
        let previous: Value = serde_json::from_slice(&bytes).ok()?;
        if previous["schema"] != SIDECAR_SCHEMA {
            return None;
        }
        let generation = previous["generation"].as_u64().filter(|value| *value > 0)?;
        let expected = serde_json::to_value(self).ok()?;
        let changed = expected
            .as_object()?
            .iter()
            .any(|(name, value)| &previous[name] != value);
        changed.then_some(generation)
    }
}

pub(crate) fn plan_posture_retirement(input: &[u8]) -> Result<Value, String> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Request {
        guard_home: PathBuf,
        postures: PublicationPostures,
    }

    let request: Request = serde_json::from_slice(input)
        .map_err(|_| "native_policy_snapshot_posture_request_invalid".to_owned())?;
    if !request.guard_home.is_absolute() {
        return Err("native_policy_snapshot_posture_home_invalid".to_owned());
    }
    Ok(serde_json::json!({
        "retire_after_generation": request.postures.generation_to_retire(&request.guard_home),
    }))
}

/// True only when the signed state under `guard_home` proves that
/// `harness` (a runtime harness key such as `claude-code`) is in Watch.
pub(crate) fn harness_in_watch(guard_home: &Path, harness: &str) -> bool {
    let state_base = guard_home.join(STATE_DIRECTORY);
    let Ok(key) = read_verifier_key(&state_base) else {
        return false;
    };
    let Some(snapshot) = authenticated_snapshot(&state_base, guard_home, &key) else {
        return false;
    };
    let Some(sidecar) = read_sidecar(guard_home, &state_base) else {
        return false;
    };
    let Some(now_us) = now_us() else {
        return false;
    };
    watch_for(&snapshot, &sidecar, harness, &key, now_us)
}

fn now_us() -> Option<u64> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?;
    Some(u64::try_from(now.as_micros()).unwrap_or(u64::MAX))
}

fn read_sidecar(guard_home: &Path, state_base: &Path) -> Option<Sidecar> {
    let bytes = read_posture_bytes(guard_home, state_base)?;
    serde_json::from_slice(&bytes).ok()
}

fn read_posture_bytes(guard_home: &Path, state_base: &Path) -> Option<Vec<u8>> {
    let path = state_base.join(SIDECAR_FILE_NAME);
    let strict = || read_private_file(&path, SIDECAR_MAX_BYTES, "harness_postures", guard_home);
    let result = strict();
    #[cfg(windows)]
    if result.is_err() {
        let _ = protect_inherited_sidecar(guard_home, state_base);
        return strict().ok().flatten();
    }
    result.ok().flatten()
}

#[cfg(windows)]
fn protect_inherited_sidecar(guard_home: &Path, state_base: &Path) -> Result<(), String> {
    // Older publishers use inherited ACLs. The bound directory only protects
    // a verified private single-link file, preserving its bytes.
    let parent = crate::resident_state::bind_windows_existing_directory(state_base, guard_home)?;
    parent
        .protect_inherited_file(std::ffi::OsStr::new(SIDECAR_FILE_NAME))
        .map_err(|_| "native_policy_snapshot_posture_acl_invalid".to_owned())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AckedBindingRequest {
    guard_home: PathBuf,
    verifier_key: [u8; 32],
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PostureCommit {
    guard_home: PathBuf,
    generation: u64,
    policy_digest: String,
    postures: PublicationPostures,
    #[serde(default)]
    resident_confirmation: Option<resident_confirmation::ResidentConfirmation>,
}

pub(crate) fn commit_posture_command(input: &[u8]) -> Result<Value, String> {
    let request: PostureCommit = serde_json::from_slice(input)
        .map_err(|_| "native_policy_snapshot_posture_request_invalid".to_owned())?;
    if !request.guard_home.is_absolute() {
        return Err("native_policy_snapshot_posture_home_invalid".to_owned());
    }
    let state_base = request.guard_home.join(STATE_DIRECTORY);
    crate::policy_store::validate_private_directory(&state_base)?;
    let lock_path = request.guard_home.join(".harness-postures.lock");
    let lock = crate::resident_state::private_lock_file(&lock_path, &request.guard_home)?;
    #[cfg(windows)]
    let (lock, _directory) = lock;
    crate::resident_state::try_lock_exclusive_briefly(&lock)
        .map_err(|_| "native_policy_snapshot_posture_commit_busy".to_owned())?;
    let key = zeroize::Zeroizing::new(read_verifier_key(&state_base)?);
    let resolved_home = request
        .guard_home
        .canonicalize()
        .map_err(|_| "native_policy_snapshot_posture_home_invalid".to_owned())?;
    let scope_digest = crate::policy_store::snapshot_scope_digest(&resolved_home.to_string_lossy());
    let current_snapshot = || {
        crate::policy_store::read_hook_acked_snapshot(&request.guard_home, &state_base, &key)
            .filter(|snapshot| {
                snapshot.generation == request.generation
                    && snapshot.policy_digest == request.policy_digest
                    && snapshot.scope_contract.scope_digest == scope_digest
            })
            .ok_or_else(|| "native_policy_snapshot_posture_ack_changed".to_owned())
    };
    let snapshot = current_snapshot()?;
    if request
        .resident_confirmation
        .as_ref()
        .is_some_and(|confirmation| !confirmation.matches(&state_base, snapshot.mode == "observe"))
    {
        return Ok(serde_json::json!({"resident_changed": true}));
    }
    let invalid = || "native_policy_snapshot_posture_request_invalid".to_owned();
    let to_timestamp = |timestamp| u64::try_from(timestamp).map_err(|_| invalid());
    let mut sidecar = Sidecar {
        schema: SIDECAR_SCHEMA.to_owned(),
        generation: snapshot.generation,
        policy_digest: snapshot.policy_digest.clone(),
        harness_postures: request.postures.harness_postures,
        harness_watch_ends_at_us: request
            .postures
            .harness_watch_ends_at_us
            .into_iter()
            .map(|(harness, deadline)| Ok((harness, to_timestamp(deadline)?)))
            .collect::<Result<_, String>>()?,
        watch_ends_at_us: request
            .postures
            .watch_ends_at_us
            .map(to_timestamp)
            .transpose()?,
        mac: String::new(),
    };
    sidecar.mac = sidecar_mac(&sidecar, &key[..]).ok_or_else(invalid)?;
    if read_sidecar(&request.guard_home, &state_base).is_some_and(|current| {
        sidecar_authentic(&current, &snapshot, &key[..]) && current.mac != sidecar.mac
    }) {
        return Err("native_policy_snapshot_posture_requires_new_generation".to_owned());
    }
    let bytes = serde_json::to_vec(&sidecar).map_err(|_| invalid())?;
    // Only now can the posture change: a refused commit leaves it as it was.
    crate::codex_hook_fail_closed::retire_watch(&state_base)?;
    persist_private_bytes(
        &state_base.join(SIDECAR_FILE_NAME),
        &bytes,
        SIDECAR_MAX_BYTES,
        "harness_postures",
        &request.guard_home,
    )?;
    let snapshot = current_snapshot()?;
    let now_us = now_us().ok_or_else(invalid)?;
    let mut published = Ok(());
    let mut watched = false;
    for (harness, file) in crate::codex_hook_fail_closed::WATCH_FILES {
        if published.is_err() || !watch_for(&snapshot, &sidecar, harness, &key[..], now_us) {
            continue;
        }
        let ends = match sidecar.harness_postures.get(harness) {
            Some(_) => sidecar.harness_watch_ends_at_us.get(harness).copied(),
            None => sidecar.watch_ends_at_us,
        };
        watched = true;
        published = crate::codex_hook_fail_closed::publish_watch_file(
            &state_base,
            file,
            &request.guard_home,
            ends,
        );
    }
    // A newer snapshot removes the files; these must not outlive it.
    if watched {
        if let Err(error) = current_snapshot() {
            crate::codex_hook_fail_closed::retire_watch(&state_base)?;
            return Err(error);
        }
    }
    published?;
    Ok(serde_json::json!({"harness_postures": sidecar.harness_postures}))
}

pub(crate) fn acked_binding_command(input: Vec<u8>) -> Result<Value, String> {
    let input = zeroize::Zeroizing::new(input);
    let AckedBindingRequest {
        guard_home,
        verifier_key,
    } = serde_json::from_slice(&input)
        .map_err(|_| "native_policy_snapshot_acked_binding_request_invalid".to_owned())?;
    let verifier_key = zeroize::Zeroizing::new(verifier_key);
    Ok(acked_binding(&guard_home, &verifier_key).unwrap_or(Value::Null))
}

pub(crate) fn vault_acked_binding_command(input: &[u8]) -> Result<Value, String> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Request {
        guard_home: PathBuf,
        #[serde(default)]
        require_vault_preference: bool,
    }

    let Request {
        guard_home,
        require_vault_preference,
    } = serde_json::from_slice(input)
        .map_err(|_| "native_policy_snapshot_acked_binding_request_invalid".to_owned())?;
    if !guard_home.is_absolute() {
        return Err("native_policy_snapshot_acked_binding_request_invalid".to_owned());
    }
    let Some(material) = crate::policy_integrity_resolver::existing_file_vault_material(
        &guard_home,
        require_vault_preference,
    ) else {
        return Ok(serde_json::json!({"key_unavailable": true}));
    };
    let key = zeroize::Zeroizing::new(material.raw_key);
    let verifier = zeroize::Zeroizing::new(guard_policy_snapshot::derive_verifier_key(&key));
    Ok(serde_json::json!({"binding": acked_binding(&guard_home, &verifier)}))
}

fn acked_binding(guard_home: &Path, verifier_key: &[u8; 32]) -> Option<Value> {
    let state_base = guard_home.join(STATE_DIRECTORY);
    let snapshot =
        crate::policy_store::read_hook_acked_snapshot(guard_home, &state_base, verifier_key)?;
    let mut binding = serde_json::json!({
        "generation": snapshot.generation,
        "policy_digest": snapshot.policy_digest,
        "runtime_identity": snapshot.runtime_identity,
        "mode": snapshot.mode,
    });
    if snapshot.command_extensions.is_some() {
        binding["command_extensions_bound"] = Value::Bool(true);
    }
    if let Some(sidecar) = read_sidecar(guard_home, &state_base)
        .filter(|sidecar| sidecar_authentic(sidecar, &snapshot, verifier_key))
        .filter(|sidecar| !sidecar.harness_postures.is_empty())
    {
        binding["harness_postures"] = serde_json::to_value(sidecar.harness_postures).ok()?;
    }
    Some(binding)
}

/// The ACKed snapshot in the authority record, when its integrity MAC holds
/// under `key` and the record names the snapshot's generation and digest.
fn authenticated_snapshot(
    state_base: &Path,
    guard_home: &Path,
    key: &[u8],
) -> Option<PolicySnapshotV3> {
    let bytes = read_private_file(
        &state_base.join(AUTHORITY_FILE_NAME),
        AUTHORITY_MAX_BYTES,
        "state",
        guard_home,
    )
    .ok()??;
    let record: Value = serde_json::from_slice(&bytes).ok()?;
    if record.get("schema").and_then(Value::as_str) != Some(AUTHORITY_SCHEMA) {
        return None;
    }
    let snapshot: PolicySnapshotV3 =
        serde_json::from_value(record.get("snapshot")?.clone()).ok()?;
    let floor = record.get("generation_floor").and_then(Value::as_u64);
    let digest = record.get("policy_digest").and_then(Value::as_str);
    let authentic = snapshot.integrity.key_id == verifier_key_id(key)
        && integrity_mac(&snapshot, key).is_ok_and(|mac| {
            crate::constant_time_eq(mac.as_bytes(), snapshot.integrity.mac.as_bytes())
        });
    (authentic
        && floor == Some(snapshot.generation)
        && digest == Some(snapshot.policy_digest.as_str()))
    .then_some(snapshot)
}

/// The Watch decision for `harness` at `now_us` (epoch microseconds) from an
/// authenticated snapshot and the sidecar beside it. A sidecar that is not
/// bound to this snapshot, or not authentic, proves nothing, and neither does
/// a Watch whose signed revert deadline has passed.
pub(crate) fn watch_for(
    snapshot: &PolicySnapshotV3,
    sidecar: &Sidecar,
    harness: &str,
    key: &[u8],
    now_us: u64,
) -> bool {
    if !sidecar_authentic(sidecar, snapshot, key) {
        return false;
    }
    let before = |deadline: Option<&u64>| deadline.is_none_or(|deadline| now_us < *deadline);
    match sidecar.harness_postures.get(harness).map(String::as_str) {
        Some(posture) => posture == WATCH && before(sidecar.harness_watch_ends_at_us.get(harness)),
        None => snapshot.mode == OBSERVE_MODE && before(sidecar.watch_ends_at_us.as_ref()),
    }
}

fn sidecar_authentic(sidecar: &Sidecar, snapshot: &PolicySnapshotV3, key: &[u8]) -> bool {
    let Some(expected) = sidecar_mac(sidecar, key) else {
        return false;
    };
    sidecar.schema == SIDECAR_SCHEMA
        && sidecar.generation == snapshot.generation
        && sidecar.policy_digest == snapshot.policy_digest
        && crate::constant_time_eq(expected.as_bytes(), sidecar.mac.as_bytes())
}

fn sidecar_mac(sidecar: &Sidecar, key: &[u8]) -> Option<String> {
    let body = sidecar_body(sidecar)?;
    let mut message = SIDECAR_DOMAIN.to_vec();
    message.extend_from_slice(body.as_bytes());
    Some(hex::encode(hmac_sha256_raw(key, &message)))
}

/// The bytes `_sidecar_mac` signs: `json.dumps` of the generation, digest,
/// sorted overrides and Watch deadlines with sorted keys and compact
/// separators. The overrides may be empty, which is the signed proof that
/// there are none. Only plain harness keys, known postures and a hex digest
/// are accepted, so the text is the same whichever JSON encoder writes it.
pub(crate) fn sidecar_body(sidecar: &Sidecar) -> Option<String> {
    let plain = |text: &str| {
        !text.is_empty()
            && text
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    };
    let digest_valid = sidecar.policy_digest.len() == 64
        && sidecar
            .policy_digest
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
    if !digest_valid
        || sidecar
            .harness_postures
            .iter()
            .any(|(harness, posture)| !plain(harness) || !POSTURES.contains(&posture.as_str()))
        || sidecar
            .harness_watch_ends_at_us
            .keys()
            .any(|harness| !plain(harness))
    {
        return None;
    }
    let postures = sidecar
        .harness_postures
        .iter()
        .map(|(harness, posture)| format!("\"{harness}\":\"{posture}\""))
        .collect::<Vec<_>>()
        .join(",");
    let ends = sidecar
        .harness_watch_ends_at_us
        .iter()
        .map(|(harness, at)| format!("\"{harness}\":{at}"))
        .collect::<Vec<_>>()
        .join(",");
    let watch_ends = sidecar
        .watch_ends_at_us
        .map_or_else(|| "null".to_owned(), |at| at.to_string());
    Some(format!(
        "{{\"generation\":{},\"harness_postures\":{{{postures}}},\"harness_watch_ends_at_us\":{{{ends}}},\"policy_digest\":\"{}\",\"watch_ends_at_us\":{watch_ends}}}",
        sidecar.generation, sidecar.policy_digest
    ))
}

#[cfg(test)]
#[path = "hook_watch_posture_tests.rs"]
pub(crate) mod tests;
