//! Metadata-only Vault reference index (`<guard_home>/vault/references.v1.json`)
//! and platform-backed secret store trait.
//!
//! Only non-sensitive display metadata and canonical SHA-256 reference digests
//! are persisted here — secret values never touch this index.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::policy_bundle_time::micros_to_utc_isoformat;
use crate::secret_reference::SecretReference;
use crate::secret_store_platform;

const INDEX_SCHEMA: &str = "guard-vault-references.v1";
const INDEX_DIR: &str = "vault";
const INDEX_FILE: &str = "references.v1.json";
const MAX_INDEX_RECORDS: usize = 2_048;

pub(crate) trait VaultSecretBackend {
    fn backend_id(&self) -> &'static str;
    fn available(&self) -> bool;
    fn exists(&self, account: &str) -> Result<bool, String>;
    fn write(&self, account: &str, value: &str) -> Result<(), String>;
    fn delete(&self, account: &str) -> Result<(), String>;
}

pub(crate) struct PlatformVaultBackend;

impl VaultSecretBackend for PlatformVaultBackend {
    fn backend_id(&self) -> &'static str {
        if cfg!(target_os = "macos") {
            "macos-keychain"
        } else if cfg!(target_os = "windows") {
            "windows-credential-manager"
        } else if cfg!(target_os = "linux") {
            "linux-secret-service"
        } else {
            "unavailable"
        }
    }

    fn available(&self) -> bool {
        secret_store_platform::has_record("hol-guard.vault.probe").is_ok()
    }

    fn exists(&self, account: &str) -> Result<bool, String> {
        secret_store_platform::has_record(account)
    }

    fn write(&self, account: &str, value: &str) -> Result<(), String> {
        secret_store_platform::write(account, value)
    }

    fn delete(&self, account: &str) -> Result<(), String> {
        secret_store_platform::delete(account)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct VaultReferenceRecord {
    pub(crate) id: String,
    pub(crate) scope: String,
    pub(crate) name: String,
    pub(crate) field: String,
    pub(crate) reference: String,
    pub(crate) reference_digest: String,
    pub(crate) source: String,
    pub(crate) created_at: String,
    pub(crate) updated_at: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct VaultReferenceIndex {
    pub(crate) schema: String,
    pub(crate) references: Vec<VaultReferenceRecord>,
}

impl Default for VaultReferenceIndex {
    fn default() -> Self {
        Self {
            schema: INDEX_SCHEMA.to_owned(),
            references: Vec::new(),
        }
    }
}

pub(crate) fn utc_now_isoformat() -> String {
    let micros = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| i64::try_from(elapsed.as_micros()).unwrap_or(0))
        .unwrap_or(0);
    micros_to_utc_isoformat(micros, "Z").unwrap_or_else(|| "1970-01-01T00:00:00Z".to_owned())
}

pub(crate) fn index_lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|poison| poison.into_inner())
}

fn index_path(guard_home: &Path) -> PathBuf {
    guard_home.join(INDEX_DIR).join(INDEX_FILE)
}

pub(crate) fn load_index(guard_home: &Path) -> Result<VaultReferenceIndex, String> {
    let path = index_path(guard_home);
    if !path.exists() {
        return Ok(VaultReferenceIndex::default());
    }
    let bytes = fs::read(&path).map_err(|_| "vault_index_unreadable".to_owned())?;
    let index: VaultReferenceIndex =
        serde_json::from_slice(&bytes).map_err(|_| "vault_index_corrupt".to_owned())?;
    if index.schema != INDEX_SCHEMA {
        return Err("vault_index_corrupt".to_owned());
    }
    Ok(index)
}

pub(crate) fn save_index(guard_home: &Path, index: &VaultReferenceIndex) -> Result<(), String> {
    let dir = guard_home.join(INDEX_DIR);
    fs::create_dir_all(&dir).map_err(|_| "vault_index_unwritable".to_owned())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
    }
    let path = dir.join(INDEX_FILE);
    let tmp = dir.join(format!("{INDEX_FILE}.{}.tmp", std::process::id()));
    let encoded =
        serde_json::to_vec_pretty(index).map_err(|_| "vault_index_unwritable".to_owned())?;
    fs::write(&tmp, encoded).map_err(|_| "vault_index_unwritable".to_owned())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    }
    fs::rename(&tmp, &path).map_err(|_| {
        let _ = fs::remove_file(&tmp);
        "vault_index_unwritable".to_owned()
    })
}

pub(crate) fn build_native_reference(
    scope: &str,
    name: &str,
    field: &str,
) -> Result<SecretReference, String> {
    let candidate = format!("guard-secret://native/{scope}/{name}#{field}");
    let parsed = SecretReference::parse(&candidate)?;
    if parsed.provider != "native" {
        return Err("secret_provider_managed_by_connection".to_owned());
    }
    Ok(parsed)
}

fn sanitize_source(raw: &str) -> &'static str {
    match raw {
        "env-import" => "env-import",
        "cli" => "cli",
        _ => "manual",
    }
}

pub(crate) fn has_capacity_for(index: &VaultReferenceIndex, digest: &str) -> bool {
    index.references.len() < MAX_INDEX_RECORDS
        || index
            .references
            .iter()
            .any(|item| item.reference_digest == digest)
}

pub(crate) fn upsert_record(
    index: &mut VaultReferenceIndex,
    parsed: &SecretReference,
    digest: &str,
    source: &str,
    now: &str,
) -> Result<VaultReferenceRecord, String> {
    let reference = parsed.to_string();
    let field = parsed.field.clone().unwrap_or_else(|| "value".to_owned());
    if let Some(existing) = index
        .references
        .iter_mut()
        .find(|item| item.reference_digest == digest)
    {
        existing.scope = parsed.scope.clone();
        existing.name = parsed.name.clone();
        existing.field = field;
        existing.reference = reference;
        existing.source = sanitize_source(source).to_owned();
        existing.updated_at = now.to_owned();
        return Ok(existing.clone());
    }
    if index.references.len() >= MAX_INDEX_RECORDS {
        return Err("vault_index_full".to_owned());
    }
    let record = VaultReferenceRecord {
        id: digest[..16].to_owned(),
        scope: parsed.scope.clone(),
        name: parsed.name.clone(),
        field,
        reference,
        reference_digest: digest.to_owned(),
        source: sanitize_source(source).to_owned(),
        created_at: now.to_owned(),
        updated_at: now.to_owned(),
    };
    index.references.push(record.clone());
    Ok(record)
}
