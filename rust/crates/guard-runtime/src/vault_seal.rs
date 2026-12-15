//! Shared OS-keychain sealing loop used by both direct `/v1/vault/import-env`
//! and daemon-path `/v1/vault/import-env-commit`.

use std::path::Path;

use serde_json::{json, Value};

use crate::secret_reference::SecretReference;
use crate::vault_routes::{
    index_has_capacity, vault_index_lock, vault_load_index, vault_save_index, vault_upsert_record,
    vault_utc_now, VaultSecretBackend,
};

pub(crate) struct SealCandidate<'a> {
    pub(crate) reference: SecretReference,
    pub(crate) digest: String,
    pub(crate) value: &'a str,
}

fn item_result(
    parsed: &SecretReference,
    field: &str,
    digest: &str,
    status: &str,
    error_code: Option<&str>,
) -> Value {
    let mut item = json!({
        "name": parsed.name,
        "field": field,
        "reference": parsed.to_string(),
        "reference_digest": digest,
        "status": status,
    });
    if let Some(code) = error_code {
        item["error_code"] = Value::String(code.to_owned());
    }
    item
}

pub(crate) fn seal_validated_entries(
    guard_home: &Path,
    backend: &dyn VaultSecretBackend,
    scope: &str,
    overwrite: bool,
    entries: &[SealCandidate<'_>],
) -> (u16, Value) {
    let _guard = vault_index_lock();
    let mut store = match vault_load_index(guard_home) {
        Ok(store) => store,
        Err(error) => return (500, json!({"ok": false, "error": error})),
    };
    let now = vault_utc_now();
    let (mut imported, mut overwritten, mut skipped, mut failed) = (0usize, 0usize, 0usize, 0usize);
    let mut results = Vec::with_capacity(entries.len());
    let mut dirty = false;

    for entry in entries {
        let parsed = &entry.reference;
        let digest = &entry.digest;
        let indexed_before = store
            .references
            .iter()
            .any(|item| item.reference_digest == *digest);
        let field = parsed.field.as_deref().unwrap_or("value");
        let native_exists = match backend.exists(digest) {
            Ok(exists) => exists,
            Err(error) if error == "native_secret_store_unavailable" => {
                let index_save_failed = dirty && vault_save_index(guard_home, &store).is_err();
                let mut payload = json!({
                    "ok": false,
                    "error": error,
                    "backend": backend.backend_id(),
                    "scope": scope,
                    "imported_count": imported,
                    "overwritten_count": overwritten,
                    "skipped_count": skipped,
                    "failed_count": failed + 1,
                    "results": results,
                });
                if index_save_failed {
                    payload["index_save_failed"] = Value::Bool(true);
                } else {
                    payload["references"] = json!(store.references);
                }
                return (503, payload);
            }
            Err(error) => {
                failed += 1;
                results.push(item_result(parsed, field, digest, "error", Some(&error)));
                continue;
            }
        };
        if native_exists && !overwrite {
            if !indexed_before {
                match vault_upsert_record(&mut store, parsed, digest, "env-import", &now) {
                    Ok(_) => dirty = true,
                    Err(error) => {
                        failed += 1;
                        results.push(item_result(parsed, field, digest, "error", Some(&error)));
                        continue;
                    }
                }
            }
            skipped += 1;
            results.push(item_result(parsed, field, digest, "skipped_existing", None));
            continue;
        }
        if !index_has_capacity(&store, digest) {
            failed += 1;
            results.push(item_result(
                parsed,
                field,
                digest,
                "error",
                Some("vault_index_full"),
            ));
            continue;
        }
        match backend.write(digest, entry.value) {
            Ok(()) => match vault_upsert_record(&mut store, parsed, digest, "env-import", &now) {
                Ok(_) => {
                    dirty = true;
                    let status = if native_exists {
                        overwritten += 1;
                        "overwritten"
                    } else {
                        imported += 1;
                        "imported"
                    };
                    results.push(item_result(parsed, field, digest, status, None));
                }
                Err(error) => {
                    let _ = backend.delete(digest);
                    failed += 1;
                    results.push(item_result(parsed, field, digest, "error", Some(&error)));
                }
            },
            Err(error) => {
                if error == "native_secret_store_unavailable" {
                    let index_save_failed = dirty && vault_save_index(guard_home, &store).is_err();
                    let mut payload = json!({
                        "ok": false,
                        "error": error,
                        "backend": backend.backend_id(),
                        "scope": scope,
                        "imported_count": imported,
                        "overwritten_count": overwritten,
                        "skipped_count": skipped,
                        "failed_count": failed + 1,
                        "results": results,
                    });
                    if index_save_failed {
                        payload["index_save_failed"] = Value::Bool(true);
                    } else {
                        payload["references"] = json!(store.references);
                    }
                    return (503, payload);
                }
                failed += 1;
                results.push(item_result(parsed, field, digest, "error", Some(&error)));
            }
        }
    }

    if dirty {
        if let Err(error) = vault_save_index(guard_home, &store) {
            return (
                500,
                json!({
                    "ok": false,
                    "error": error,
                    "index_save_failed": true,
                    "backend": backend.backend_id(),
                    "scope": scope,
                    "imported_count": imported,
                    "overwritten_count": overwritten,
                    "skipped_count": skipped,
                    "failed_count": failed,
                    "results": results,
                }),
            );
        }
    }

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
