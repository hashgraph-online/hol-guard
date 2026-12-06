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

use index::{
    build_native_reference, has_capacity_for, index_lock, load_index, save_index, upsert_record,
    utc_now_isoformat,
};
pub(crate) use index::{
    build_native_reference as index_build_native_reference, has_capacity_for as index_has_capacity,
    index_lock as vault_index_lock, load_index as vault_load_index, save_index as vault_save_index,
    upsert_record as vault_upsert_record, utc_now_isoformat as vault_utc_now,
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

pub(crate) fn owns(method: &str, path: &str) -> bool {
    matches!(
        (method, path),
        ("GET", PATH_REFERENCES)
            | ("POST", PATH_IMPORT_ENV)
            | ("POST", PATH_REGISTER)
            | ("POST", PATH_DELETE)
            | ("POST", PATH_VERIFY)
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
        ("POST", crate::vault_path_browse::PATH_BROWSE) => crate::vault_path_browse::browse(body),
        ("POST", crate::vault_path_import::PATH_PREVIEW) => crate::vault_path_import::preview(body),
        ("POST", crate::vault_path_import::PATH_COMMIT) => {
            crate::vault_path_import::commit(guard_home, backend, body)
        }
        ("POST", PATH_REGISTER) => register_reference(guard_home, backend, body),
        ("POST", PATH_DELETE) => delete_reference(guard_home, backend, body),
        ("POST", PATH_VERIFY) => verify_reference(backend, body),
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

    let _guard = index_lock();
    let mut store = match load_index(guard_home) {
        Ok(store) => store,
        Err(error) => return (500, json!({"ok": false, "error": error})),
    };
    let now = utc_now_isoformat();
    let (mut imported, mut overwritten, mut skipped, mut failed) = (0usize, 0usize, 0usize, 0usize);
    let mut results = Vec::with_capacity(request.entries.len());
    let mut dirty = false;

    for (entry, (parsed, digest)) in request.entries.iter().zip(validated) {
        let indexed_before = store
            .references
            .iter()
            .any(|item| item.reference_digest == digest);
        let field = parsed.field.as_deref().unwrap_or("value");
        let native_exists = match backend.exists(&digest) {
            Ok(exists) => exists,
            Err(error) if error == "native_secret_store_unavailable" => {
                if dirty {
                    let _ = save_index(guard_home, &store);
                }
                return (
                    503,
                    json!({
                        "ok": false,
                        "error": error,
                        "backend": backend.backend_id(),
                        "imported_count": imported,
                        "overwritten_count": overwritten,
                        "skipped_count": skipped,
                        "failed_count": failed,
                        "results": results,
                        "references": store.references,
                    }),
                );
            }
            Err(error) => {
                // Fail closed when existence cannot be proven: never overwrite
                // an unreadable or ambiguous store item silently.
                failed += 1;
                results.push(json!({
                    "name": parsed.name,
                    "field": field,
                    "reference": parsed.to_string(),
                    "reference_digest": digest,
                    "status": "error",
                    "error_code": error,
                }));
                continue;
            }
        };
        if native_exists && !request.overwrite {
            if !indexed_before
                && upsert_record(&mut store, &parsed, &digest, "env-import", &now).is_ok()
            {
                dirty = true;
            }
            skipped += 1;
            results.push(json!({
                "name": parsed.name,
                "field": field,
                "reference": parsed.to_string(),
                "reference_digest": digest,
                "status": "skipped_existing",
            }));
            continue;
        }
        if !has_capacity_for(&store, &digest) {
            failed += 1;
            results.push(json!({
                "name": parsed.name,
                "field": field,
                "reference": parsed.to_string(),
                "reference_digest": digest,
                "status": "error",
                "error_code": "vault_index_full",
            }));
            continue;
        }
        match backend.write(&digest, entry.value.as_str()) {
            Ok(()) => match upsert_record(&mut store, &parsed, &digest, "env-import", &now) {
                Ok(_) => {
                    dirty = true;
                    let status = if native_exists {
                        overwritten += 1;
                        "overwritten"
                    } else {
                        imported += 1;
                        "imported"
                    };
                    results.push(json!({
                        "name": parsed.name,
                        "field": field,
                        "reference": parsed.to_string(),
                        "reference_digest": digest,
                        "status": status,
                    }));
                }
                Err(error) => {
                    let _ = backend.delete(&digest);
                    failed += 1;
                    results.push(json!({
                        "name": parsed.name,
                        "field": field,
                        "reference": parsed.to_string(),
                        "reference_digest": digest,
                        "status": "error",
                        "error_code": error,
                    }));
                }
            },
            Err(error) => {
                if error == "native_secret_store_unavailable" {
                    if dirty {
                        let _ = save_index(guard_home, &store);
                    }
                    return (
                        503,
                        json!({
                            "ok": false,
                            "error": error,
                            "backend": backend.backend_id(),
                            "imported_count": imported,
                            "overwritten_count": overwritten,
                            "skipped_count": skipped,
                            "failed_count": failed + 1,
                            "results": results,
                        }),
                    );
                }
                failed += 1;
                results.push(json!({
                    "name": parsed.name,
                    "field": field,
                    "reference": parsed.to_string(),
                    "reference_digest": digest,
                    "status": "error",
                    "error_code": error,
                }));
            }
        }
    }

    if dirty {
        if let Err(error) = save_index(guard_home, &store) {
            return (
                500,
                json!({
                    "ok": false,
                    "error": error,
                    "index_save_failed": true,
                    "backend": backend.backend_id(),
                    "imported_count": imported,
                    "overwritten_count": overwritten,
                    "skipped_count": skipped,
                    "failed_count": failed,
                    "results": results,
                }),
            );
        }
    }
    let scope = request.scope.clone();
    drop(request);

    (
        200,
        json!({
            "ok": true,
            "backend": backend.backend_id(),
            "scope": scope,
            "imported_count": imported,
            "overwritten_count": overwritten,
            "skipped_count": skipped,
            "failed_count": failed,
            "results": results,
            "references": store.references,
        }),
    )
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
            "references": store.references,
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

#[cfg(test)]
#[path = "vault_routes_tests.rs"]
mod tests;
