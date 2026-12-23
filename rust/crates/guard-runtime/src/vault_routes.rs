//! Native Vault reference and write-only `.env` import route handlers.
//!
//! Secret values exist only in resident memory wrapped in `Zeroizing<String>`
//! while being sealed into the operating-system secure store. Responses and
//! the metadata index store metadata and SHA-256 reference digests only.

use std::collections::HashSet;
use std::path::Path;

use serde::Deserialize;
use serde_json::{json, Value};
use zeroize::Zeroizing;

#[path = "vault_index.rs"]
mod index;

pub(crate) use index::{
    build_native_reference as index_build_native_reference, has_capacity_for as index_has_capacity,
    index_lock as vault_index_lock, load_index as vault_load_index,
    normalize_allowed_host as vault_normalize_allowed_host,
    normalize_allowed_hosts as vault_normalize_allowed_hosts, save_index as vault_save_index,
    upsert_record as vault_upsert_record, utc_now_isoformat as vault_utc_now,
};
use index::{
    build_native_reference, index_lock, load_index, normalize_allowed_hosts, save_index,
    update_allowed_hosts, upsert_record, utc_now_isoformat,
};
pub(crate) use index::{PlatformVaultBackend, VaultSecretBackend};

use crate::secret_reference::SecretReference;
use crate::secret_store_platform;

const MAX_IMPORT_ENTRIES_PER_REQUEST: usize = 64;

pub(crate) const PATH_REFERENCES: &str = "/v1/vault/references";
pub(crate) const PATH_IMPORT_ENV: &str = "/v1/vault/import-env";
pub(crate) const PATH_REGISTER: &str = "/v1/vault/references/register";
pub(crate) const PATH_DELETE: &str = "/v1/vault/references/delete";
pub(crate) const PATH_VERIFY: &str = "/v1/vault/references/verify";
pub(crate) const PATH_POLICY: &str = "/v1/vault/references/policy";

pub(crate) fn owns(method: &str, path: &str) -> bool {
    matches!(
        (method, path),
        ("GET", PATH_REFERENCES)
            | ("POST", PATH_IMPORT_ENV)
            | ("POST", PATH_REGISTER)
            | ("POST", PATH_DELETE)
            | ("POST", PATH_VERIFY)
            | ("POST", PATH_POLICY)
            | ("POST", crate::vault_native_picker::PATH_PICK_NATIVE)
            | ("POST", crate::vault_path_browse::PATH_BROWSE)
            | ("POST", crate::vault_path_import::PATH_PREVIEW)
            | ("POST", crate::vault_path_import::PATH_COMMIT)
    )
}

fn deserialize_zeroizing<'de, D>(deserializer: D) -> Result<Zeroizing<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    String::deserialize(deserializer).map(Zeroizing::new)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ImportEnvRequest {
    scope: String,
    #[serde(default)]
    overwrite: bool,
    entries: Vec<ImportEnvEntry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ImportEnvEntry {
    name: String,
    #[serde(default = "default_field")]
    field: String,
    #[serde(deserialize_with = "deserialize_zeroizing")]
    value: Zeroizing<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RegisterReferenceRequest {
    scope: String,
    name: String,
    #[serde(default = "default_field")]
    field: String,
    #[serde(default = "default_manual_source")]
    source: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReferenceLookupRequest {
    reference: String,
}

fn default_field() -> String {
    "value".to_owned()
}

fn default_manual_source() -> String {
    "manual".to_owned()
}

pub(crate) fn serve(
    guard_home: &Path,
    backend: &dyn VaultSecretBackend,
    method: &str,
    path: &str,
    body: &[u8],
) -> (u16, Value) {
    match (method, path) {
        ("GET", PATH_REFERENCES) => list_references(guard_home, backend),
        ("POST", PATH_IMPORT_ENV) => import_env(guard_home, backend, body),
        ("POST", crate::vault_native_picker::PATH_PICK_NATIVE) => {
            crate::vault_native_picker::pick(body)
        }
        ("POST", crate::vault_path_browse::PATH_BROWSE) => crate::vault_path_browse::browse(body),
        ("POST", crate::vault_path_import::PATH_PREVIEW) => crate::vault_path_import::preview(body),
        ("POST", crate::vault_path_import::PATH_COMMIT) => {
            crate::vault_path_import::commit(guard_home, backend, body)
        }
        ("POST", PATH_REGISTER) => register_reference(guard_home, backend, body),
        ("POST", PATH_DELETE) => delete_reference(guard_home, backend, body),
        ("POST", PATH_VERIFY) => verify_reference(backend, body),
        ("POST", PATH_POLICY) => update_reference_policy(guard_home, backend, body),
        _ => (404, json!({"ok": false, "error": "vault_route_not_found"})),
    }
}

fn list_references(guard_home: &Path, backend: &dyn VaultSecretBackend) -> (u16, Value) {
    let _guard = index_lock();
    let store = match load_index(guard_home) {
        Ok(store) => store,
        Err(error) => return (500, json!({"ok": false, "error": error})),
    };
    (
        200,
        json!({
            "ok": true,
            "backend": backend.backend_id(),
            "backend_available": backend.available(),
            "references": store.references,
        }),
    )
}

fn validate_import_entries(
    request: &ImportEnvRequest,
) -> Result<Vec<(SecretReference, String)>, (u16, Value)> {
    if request.entries.is_empty() || request.entries.len() > MAX_IMPORT_ENTRIES_PER_REQUEST {
        return Err((
            400,
            json!({"ok": false, "error": "vault_import_entry_count_invalid"}),
        ));
    }
    let mut seen_digests = HashSet::with_capacity(request.entries.len());
    let mut validated = Vec::with_capacity(request.entries.len());
    for entry in &request.entries {
        let parsed =
            build_native_reference(&request.scope, &entry.name, &entry.field).map_err(|_| {
                (
                    400,
                    json!({"ok": false, "error": "secret_reference_invalid"}),
                )
            })?;
        let digest = parsed.canonical_digest();
        if !seen_digests.insert(digest.clone()) {
            return Err((
                400,
                json!({"ok": false, "error": "vault_import_duplicate_name"}),
            ));
        }
        let value = entry.value.as_str();
        if value.is_empty()
            || value.len() > secret_store_platform::MAX_SECRET_BYTES
            || value.chars().any(char::is_control)
        {
            return Err((
                400,
                json!({
                    "ok": false,
                    "error": "native_secret_store_invalid",
                    "invalid_name": entry.name,
                }),
            ));
        }
        validated.push((parsed, digest));
    }
    Ok(validated)
}

fn import_env(guard_home: &Path, backend: &dyn VaultSecretBackend, body: &[u8]) -> (u16, Value) {
    let request: ImportEnvRequest = match serde_json::from_slice(body) {
        Ok(request) => request,
        Err(_) => {
            return (
                400,
                json!({"ok": false, "error": "vault_import_payload_invalid"}),
            );
        }
    };
    if !backend.available() {
        return (
            503,
            json!({"ok": false, "error": "native_secret_store_unavailable", "backend": backend.backend_id()}),
        );
    }
    let validated = match validate_import_entries(&request) {
        Ok(validated) => validated,
        Err(reply) => return reply,
    };
    let candidates: Vec<crate::vault_seal::SealCandidate<'_>> = request
        .entries
        .iter()
        .zip(validated)
        .map(
            |(entry, (reference, digest))| crate::vault_seal::SealCandidate {
                reference,
                digest,
                value: entry.value.as_str(),
            },
        )
        .collect();
    let reply = crate::vault_seal::seal_validated_entries(
        guard_home,
        backend,
        &request.scope,
        request.overwrite,
        &candidates,
    );
    drop(candidates);
    drop(request);
    reply
}

fn register_reference(
    guard_home: &Path,
    backend: &dyn VaultSecretBackend,
    body: &[u8],
) -> (u16, Value) {
    let request: RegisterReferenceRequest = match serde_json::from_slice(body) {
        Ok(request) => request,
        Err(_) => {
            return (
                400,
                json!({"ok": false, "error": "vault_register_payload_invalid"}),
            );
        }
    };
    let parsed = match build_native_reference(&request.scope, &request.name, &request.field) {
        Ok(parsed) => parsed,
        Err(error) => return (400, json!({"ok": false, "error": error})),
    };
    let digest = parsed.canonical_digest();
    let _guard = index_lock();
    let mut store = match load_index(guard_home) {
        Ok(store) => store,
        Err(error) => return (500, json!({"ok": false, "error": error})),
    };
    let now = utc_now_isoformat();
    let record = match upsert_record(&mut store, &parsed, &digest, &request.source, &now) {
        Ok(record) => record,
        Err(error) => return (400, json!({"ok": false, "error": error})),
    };
    if let Err(error) = save_index(guard_home, &store) {
        return (500, json!({"ok": false, "error": error}));
    }
    let references = store.references;
    drop(_guard);
    let state = match backend.exists(&digest) {
        Ok(true) => "available",
        Ok(false) => "missing",
        Err(_) => "unavailable",
    };
    (
        200,
        json!({
            "ok": true,
            "backend": backend.backend_id(),
            "state": state,
            "record": record,
            "references": references,
        }),
    )
}

fn delete_reference(
    guard_home: &Path,
    backend: &dyn VaultSecretBackend,
    body: &[u8],
) -> (u16, Value) {
    let request: ReferenceLookupRequest = match serde_json::from_slice(body) {
        Ok(request) => request,
        Err(_) => {
            return (
                400,
                json!({"ok": false, "error": "vault_delete_payload_invalid"}),
            );
        }
    };
    let parsed = match SecretReference::parse(&request.reference) {
        Ok(parsed) if parsed.provider == "native" => parsed,
        Ok(_) => {
            return (
                400,
                json!({"ok": false, "error": "secret_provider_managed_by_connection"}),
            );
        }
        Err(error) => return (400, json!({"ok": false, "error": error})),
    };
    let digest = parsed.canonical_digest();
    let _guard = index_lock();
    let mut store = match load_index(guard_home) {
        Ok(store) => store,
        Err(error) => return (500, json!({"ok": false, "error": error})),
    };
    if let Err(error) = backend.delete(&digest) {
        let status = if error == "native_secret_store_unavailable" {
            503
        } else {
            500
        };
        return (status, json!({"ok": false, "error": error}));
    }
    match backend.exists(&digest) {
        Ok(false) => {}
        Ok(true) => {
            return (
                500,
                json!({"ok": false, "error": "native_secret_store_delete_verification_failed"}),
            );
        }
        Err(error) => return (503, json!({"ok": false, "error": error})),
    }
    store
        .references
        .retain(|item| item.reference_digest != digest);
    if let Err(error) = save_index(guard_home, &store) {
        return (500, json!({"ok": false, "error": error}));
    }
    (
        200,
        json!({
            "ok": true,
            "reference": parsed.to_string(),
            "reference_digest": digest,
            "deleted": true,
            "verified_absent": true,
            "references": store.references,
        }),
    )
}

fn verify_reference(backend: &dyn VaultSecretBackend, body: &[u8]) -> (u16, Value) {
    let request: ReferenceLookupRequest = match serde_json::from_slice(body) {
        Ok(request) => request,
        Err(_) => {
            return (
                400,
                json!({"ok": false, "error": "vault_verify_payload_invalid"}),
            );
        }
    };
    let parsed = match SecretReference::parse(&request.reference) {
        Ok(parsed) if parsed.provider == "native" => parsed,
        Ok(_) => {
            return (
                400,
                json!({"ok": false, "error": "secret_provider_managed_by_connection"}),
            );
        }
        Err(error) => return (400, json!({"ok": false, "error": error})),
    };
    let digest = parsed.canonical_digest();
    let state = match backend.exists(&digest) {
        Ok(true) => "available",
        Ok(false) => "missing",
        Err(_) => "unavailable",
    };
    (
        200,
        json!({
            "ok": true,
            "backend": backend.backend_id(),
            "reference": parsed.to_string(),
            "reference_digest": digest,
            "state": state,
        }),
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReferencePolicyRequest {
    reference: String,
    allowed_hosts: Vec<String>,
    #[serde(default)]
    allow_direct_env: Option<bool>,
}

fn update_reference_policy(
    guard_home: &Path,
    backend: &dyn VaultSecretBackend,
    body: &[u8],
) -> (u16, Value) {
    let request: ReferencePolicyRequest = match serde_json::from_slice(body) {
        Ok(request) => request,
        Err(_) => {
            return (
                400,
                json!({"ok": false, "error": "vault_policy_payload_invalid"}),
            );
        }
    };
    let parsed = match SecretReference::parse(&request.reference) {
        Ok(parsed) if parsed.provider == "native" => parsed,
        Ok(_) => {
            return (
                400,
                json!({"ok": false, "error": "secret_provider_managed_by_connection"}),
            );
        }
        Err(error) => return (400, json!({"ok": false, "error": error})),
    };
    let hosts = match normalize_allowed_hosts(&request.allowed_hosts) {
        Ok(hosts) => hosts,
        Err(error) => return (400, json!({"ok": false, "error": error})),
    };
    let digest = parsed.canonical_digest();
    let _guard = index_lock();
    let mut store = match load_index(guard_home) {
        Ok(store) => store,
        Err(error) => return (500, json!({"ok": false, "error": error})),
    };
    let now = utc_now_isoformat();
    let record =
        match update_allowed_hosts(&mut store, &digest, hosts, request.allow_direct_env, &now) {
            Ok(record) => record,
            Err(error) => {
                let status = if error == "vault_reference_not_found" {
                    404
                } else {
                    400
                };
                return (status, json!({"ok": false, "error": error}));
            }
        };
    if let Err(error) = save_index(guard_home, &store) {
        return (500, json!({"ok": false, "error": error}));
    }
    (
        200,
        json!({
            "ok": true,
            "backend": backend.backend_id(),
            "record": record,
            "references": store.references,
        }),
    )
}

#[cfg(test)]
#[path = "vault_routes_tests.rs"]
mod tests;
