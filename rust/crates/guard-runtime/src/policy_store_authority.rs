use super::policy_store_migration::load_legacy_authority;
use super::policy_store_persistence::{read_generation_floor, read_private_json};
use super::*;
use guard_policy_snapshot::{canonical_json_bytes, SnapshotError};
use sha2::{Digest, Sha256};
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

#[path = "policy_store_authority_watch.rs"]
mod watch;

pub(super) fn authority_fingerprint(path: &Path) -> Option<String> {
    let metadata = fs::symlink_metadata(path).ok()?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return None;
    }
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    let mut file = options.open(path).ok()?;
    let opened = file.metadata().ok()?;
    if !opened.is_file() || opened.len() != metadata.len() {
        return None;
    }
    let capacity = usize::try_from(opened.len().min(AUTHORITY_RECORD_MAX_BYTES)).unwrap_or(0);
    let mut bytes = Vec::with_capacity(capacity);
    file.by_ref()
        .take(AUTHORITY_RECORD_MAX_BYTES + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() as u64 > AUTHORITY_RECORD_MAX_BYTES {
        return None;
    }
    let mut hasher = Sha256::new();
    hasher.update(b"hol-guard-authority-fingerprint-v2\0");
    hasher.update(metadata.len().to_be_bytes());
    hasher.update([u8::from(metadata.permissions().readonly())]);
    if let Ok(modified) = metadata.modified() {
        if let Ok(duration) = modified.duration_since(UNIX_EPOCH) {
            hasher.update(duration.as_secs().to_be_bytes());
            hasher.update(duration.subsec_nanos().to_be_bytes());
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        hasher.update(metadata.dev().to_be_bytes());
        hasher.update(metadata.ino().to_be_bytes());
        hasher.update(metadata.permissions().mode().to_be_bytes());
        hasher.update(metadata.uid().to_be_bytes());
        hasher.update(metadata.gid().to_be_bytes());
        hasher.update(metadata.nlink().to_be_bytes());
        hasher.update(opened.dev().to_be_bytes());
        hasher.update(opened.ino().to_be_bytes());
    }
    hasher.update((bytes.len() as u64).to_be_bytes());
    hasher.update(bytes);
    Some(hex::encode(hasher.finalize()))
}

pub(super) fn start_authority_watcher(
    path: PathBuf,
    observed: Arc<Mutex<Option<String>>>,
    changed: Weak<AtomicBool>,
) {
    start_authority_watcher_with_sample_hook(path, observed, changed, || {});
}

fn start_authority_watcher_with_sample_hook<F>(
    path: PathBuf,
    observed: Arc<Mutex<Option<String>>>,
    changed: Weak<AtomicBool>,
    after_sample: F,
) where
    F: Fn() + Send + 'static,
{
    let _ = thread::Builder::new()
        .name("hol-guard-policy-authority-watch".to_owned())
        .spawn(move || {
            let mut watcher = watch::AuthorityWatcher::new(&path);
            loop {
                let Some(changed) = changed.upgrade() else {
                    break;
                };
                watcher.arm(&path);
                match observed.lock() {
                    Ok(expected) => {
                        let current = authority_fingerprint(&path);
                        after_sample();
                        if *expected != current {
                            changed.store(true, Ordering::SeqCst);
                        }
                    }
                    Err(_) => changed.store(true, Ordering::SeqCst),
                }
                watcher.wait();
            }
        });
}

pub(super) fn encode_ack(
    snapshot: &PolicySnapshotV3,
    idempotent: bool,
    resident_generation: u64,
    workspace_readiness_publication: Option<String>,
    windows_evidence_publication: Option<String>,
) -> Result<Vec<u8>, String> {
    serde_json::to_vec(&PolicySnapshotAckV1 {
        status: "accepted".to_owned(),
        generation: snapshot.generation,
        policy_digest: snapshot.policy_digest.clone(),
        idempotent,
        resident_generation,
        workspace_readiness_publication,
        windows_evidence_publication,
    })
    .map_err(|_| "native_policy_snapshot_ack_encode_failed".to_owned())
}

pub(super) fn encode_requires_new_generation(
    state: &PolicyState,
    resident_generation: u64,
) -> Result<Vec<u8>, String> {
    let Some(policy_digest) = state.policy_digest.as_ref() else {
        return Err("native_policy_snapshot_invalid".to_owned());
    };
    if state.generation_floor == 0 {
        return Err("native_policy_snapshot_invalid".to_owned());
    }
    serde_json::to_vec(&PolicySnapshotAckV1 {
        status: POLICY_SNAPSHOT_ACK_REQUIRES_NEW_GENERATION.to_owned(),
        generation: state.generation_floor,
        policy_digest: policy_digest.clone(),
        idempotent: false,
        resident_generation,
        workspace_readiness_publication: None,
        windows_evidence_publication: None,
    })
    .map_err(|_| "native_policy_snapshot_ack_encode_failed".to_owned())
}

pub(super) fn snapshot_error(error: SnapshotError) -> String {
    error.to_string()
}

pub(super) fn now_ms() -> Result<u64, String> {
    let value = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "native_resident_clock_invalid".to_owned())?
        .as_millis();
    u64::try_from(value).map_err(|_| "native_resident_clock_invalid".to_owned())
}

pub(super) fn authorities_unchanged(store: &PolicySnapshotStore) -> bool {
    let policy_matches = sampled_under_lock(&store.authority_observed, || {
        authority_fingerprint(&store.authority_path)
    });
    let approval_matches = sampled_under_lock(&store.approval_authority_observed, || {
        store
            .approval_authority
            .as_ref()
            .map(|authority| authority_fingerprint(&authority.path))
            .unwrap_or_else(|| {
                authority_fingerprint(
                    &store
                        .authority_path
                        .with_file_name(approval_authority::APPROVAL_AUTHORITY_FILE_NAME),
                )
            })
    });
    let approval_v4_matches = sampled_under_lock(&store.approval_v4_authority_observed, || {
        store
            .approval_v4_authority
            .as_ref()
            .and_then(|authority| authority_fingerprint(&authority.path))
            .or_else(|| {
                authority_fingerprint(
                    &store
                        .authority_path
                        .with_file_name(approval_v4_authority::AUTHORITY_FILE_NAME),
                )
            })
    });
    policy_matches && approval_matches && approval_v4_matches
}

/// Whether the authority file still has the fingerprint last recorded for
/// it, sampled while holding the record's lock as the watcher does. A push
/// replaces the file and its recorded fingerprint under that lock, so a
/// sample taken before it could pair the old file with the new record and
/// mark the store changed until the next push.
fn sampled_under_lock(
    observed: &Mutex<Option<String>>,
    sample: impl FnOnce() -> Option<String>,
) -> bool {
    observed
        .lock()
        .map(|observed| *observed == sample())
        .unwrap_or(false)
}

pub(super) fn authority_unchanged_fenced(store: &PolicySnapshotStore) -> bool {
    let unchanged = authorities_unchanged(store);
    if !unchanged {
        store.authority_changed.store(true, Ordering::SeqCst);
    }
    unchanged
}

#[cfg_attr(not(test), allow(dead_code))]
pub(super) fn scope_digest(guard_home: &str) -> String {
    scope_digest_string(&canonical_scope_text(guard_home))
}

pub(super) fn scope_digest_string(guard_home: &str) -> String {
    let mut digest = Sha256::new();
    digest.update(guard_home.as_bytes());
    hex::encode(digest.finalize())
}

pub(super) fn normalize_scope_text(value: &str) -> String {
    #[cfg(windows)]
    {
        let mut normalized = value.replace('/', "\\");
        let folded = normalized.to_ascii_lowercase();
        if folded.starts_with("\\\\?\\unc\\") {
            normalized = format!("\\\\{}", &normalized[8..]);
        } else if folded.starts_with("\\\\?\\") {
            normalized = normalized[4..].to_owned();
        }
        while normalized.len() > 3 && normalized.ends_with('\\') {
            normalized.pop();
        }
        normalized.to_ascii_lowercase()
    }
    #[cfg(not(windows))]
    {
        #[cfg(any(target_os = "macos", target_os = "ios"))]
        if let Some(stripped) = value.strip_prefix("/private/") {
            return format!("/{stripped}");
        }
        value.to_owned()
    }
}

pub(super) fn canonical_scope_text(value: &str) -> String {
    let canonical = fs::canonicalize(value)
        .map(|path| path.to_string_lossy().into_owned())
        .unwrap_or_else(|_| value.to_owned());
    normalize_scope_text(&canonical)
}

pub(super) fn scope_binding_for_state_base(state_base: &Path) -> (String, String) {
    let guard_home = if state_base
        .file_name()
        .is_some_and(|name| name == "native-runtime")
    {
        state_base.parent().unwrap_or(state_base)
    } else {
        state_base
    };
    let canonical = canonical_scope_text(&guard_home.to_string_lossy());
    let digest = scope_digest_string(&canonical);
    (canonical, digest)
}

pub(super) fn load_authority(
    authority_path: &Path,
    legacy_floor_path: &Path,
    expected_runtime_identity: &str,
    expected_rule_digest: &str,
    expected_scope_digest: &str,
    verifier_key: &[u8; VERIFIER_KEY_BYTES],
) -> Result<LoadedAuthority, String> {
    let private_root = authority_path
        .parent()
        .ok_or_else(|| "native_policy_snapshot_authority_parent_missing".to_owned())
        .and_then(crate::resident_state::private_root_for_state_base)?;
    let authority = match read_private_json(
        authority_path,
        AUTHORITY_RECORD_MAX_BYTES,
        "state",
        &private_root,
    ) {
        Ok(value) => value,
        Err(error) => {
            if let Some(floor) = read_generation_floor(legacy_floor_path, verifier_key)? {
                return Ok(LoadedAuthority {
                    snapshot: None,
                    recovered_snapshot: None,
                    canonical_bytes: Vec::new(),
                    generation_floor: floor.generation,
                    policy_digest: Some(floor.policy_digest),
                    invalid_on_startup: true,
                    migrate: true,
                    command_control_floor: None,
                    business_policy_floor: None,
                });
            }
            return Err(error);
        }
    };
    let Some((value, bytes)) = authority else {
        return load_legacy_authority(
            None,
            legacy_floor_path,
            expected_runtime_identity,
            expected_rule_digest,
            expected_scope_digest,
            verifier_key,
        );
    };
    match value.get("schema").and_then(Value::as_str) {
        Some(AUTHORITY_RECORD_SCHEMA) => load_combined_authority(
            &value,
            &bytes,
            expected_runtime_identity,
            expected_rule_digest,
            expected_scope_digest,
            verifier_key,
        ),
        Some(guard_policy_snapshot::POLICY_SNAPSHOT_SCHEMA) => load_legacy_authority(
            Some((value, bytes)),
            legacy_floor_path,
            expected_runtime_identity,
            expected_rule_digest,
            expected_scope_digest,
            verifier_key,
        ),
        _ => {
            if let Some(floor) = read_generation_floor(legacy_floor_path, verifier_key)? {
                Ok(LoadedAuthority {
                    snapshot: None,
                    recovered_snapshot: None,
                    canonical_bytes: Vec::new(),
                    generation_floor: floor.generation,
                    policy_digest: Some(floor.policy_digest),
                    invalid_on_startup: true,
                    migrate: true,
                    command_control_floor: None,
                    business_policy_floor: None,
                })
            } else {
                Err("native_policy_snapshot_state_invalid".to_owned())
            }
        }
    }
}

pub(super) fn load_current_authority(
    authority_path: &Path,
    expected_runtime_identity: &str,
    expected_rule_digest: &str,
    expected_scope_digest: &str,
    verifier_key: &[u8; VERIFIER_KEY_BYTES],
) -> Result<LoadedAuthority, String> {
    let private_root = authority_path
        .parent()
        .ok_or_else(|| "native_policy_snapshot_authority_parent_missing".to_owned())
        .and_then(crate::resident_state::private_root_for_state_base)?;
    let Some((value, bytes)) = read_private_json(
        authority_path,
        AUTHORITY_RECORD_MAX_BYTES,
        "state",
        &private_root,
    )?
    else {
        return Ok(LoadedAuthority {
            snapshot: None,
            recovered_snapshot: None,
            canonical_bytes: Vec::new(),
            generation_floor: 0,
            policy_digest: None,
            invalid_on_startup: false,
            migrate: false,
            command_control_floor: None,
            business_policy_floor: None,
        });
    };
    if value.get("schema").and_then(Value::as_str) != Some(AUTHORITY_RECORD_SCHEMA) {
        return Err("native_policy_snapshot_state_invalid".to_owned());
    }
    load_combined_authority(
        &value,
        &bytes,
        expected_runtime_identity,
        expected_rule_digest,
        expected_scope_digest,
        verifier_key,
    )
}

pub(super) fn load_combined_authority(
    value: &Value,
    bytes: &[u8],
    expected_runtime_identity: &str,
    expected_rule_digest: &str,
    expected_scope_digest: &str,
    verifier_key: &[u8; VERIFIER_KEY_BYTES],
) -> Result<LoadedAuthority, String> {
    let record: PolicyAuthorityRecordV3 = serde_json::from_value(value.clone())
        .map_err(|_| "native_policy_snapshot_state_invalid".to_owned())?;
    let canonical = canonical_json_bytes(value).map_err(snapshot_error)?;
    if bytes != canonical
        || record.schema != AUTHORITY_RECORD_SCHEMA
        || record.generation_floor == 0
        || !is_lower_hex(&record.policy_digest, 64)
        || !is_lower_hex(&record.floor_mac, 64)
        || !crate::constant_time_eq(
            super::policy_store_business_floor::authority_floor_mac(
                record.generation_floor,
                &record.policy_digest,
                record.command_control_floor.as_ref(),
                record.business_policy_floor.as_deref(),
                verifier_key,
            )?
            .as_bytes(),
            record.floor_mac.as_bytes(),
        )
    {
        return Err("native_policy_snapshot_state_invalid".to_owned());
    }
    let mut snapshot = None;
    let mut canonical_snapshot = Vec::new();
    let mut invalid_on_startup = false;
    let mut business_floor = record.business_policy_floor;
    let mut migrate = false;
    let mut recovered_snapshot = None;
    if let Some(candidate) = record.snapshot {
        // Recover an old record's floor only from authenticated whole content,
        // including expired snapshots. This grants no current admission.
        if business_floor.is_none()
            && candidate.business_policy.is_some()
            && candidate.generation == record.generation_floor
            && candidate.policy_digest == record.policy_digest
            && candidate.scope_contract.scope_digest == expected_scope_digest
            && validate_v3(
                &candidate,
                record.generation_floor,
                &candidate.runtime_identity,
                &candidate.rule_digest,
                verifier_key,
                candidate.issued_at_ms,
            )
            .is_ok()
        {
            business_floor = super::policy_store_business_floor::snapshot_floor(Some(&candidate))?;
            migrate = true;
            recovered_snapshot = Some(candidate.clone());
        }
        if candidate.generation != record.generation_floor
            || candidate.policy_digest != record.policy_digest
            || super::policy_store_command_floor::next_floor(
                record.command_control_floor.as_ref(),
                &candidate,
            )
            .ok()
                != Some(record.command_control_floor.clone())
            || super::policy_store_business_floor::next_floor(business_floor.as_deref(), &candidate)
                .ok()
                != Some(business_floor.clone())
        {
            invalid_on_startup = true;
        } else if validate_v3(
            &candidate,
            record.generation_floor,
            expected_runtime_identity,
            expected_rule_digest,
            verifier_key,
            now_ms()?,
        )
        .is_ok()
            && candidate.scope_contract.scope_digest == expected_scope_digest
        {
            canonical_snapshot = snapshot_bytes(&candidate).map_err(snapshot_error)?;
            snapshot = Some(candidate);
        }
    }
    Ok(LoadedAuthority {
        snapshot,
        recovered_snapshot,
        canonical_bytes: canonical_snapshot,
        generation_floor: record.generation_floor,
        policy_digest: Some(record.policy_digest),
        invalid_on_startup,
        migrate,
        command_control_floor: record.command_control_floor,
        business_policy_floor: business_floor,
    })
}

#[cfg(test)]
#[path = "policy_store_authority_tests.rs"]
mod tests;
