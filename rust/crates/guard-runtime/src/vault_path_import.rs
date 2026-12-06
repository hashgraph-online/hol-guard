//! Daemon-side `.env` path preview and commit.
//!
//! Secret values never enter the browser: the dashboard sends a `.env` or
//! folder path, the daemon reads and parses the file itself, previews key names
//! and byte lengths only, and seals selected keys straight into the OS
//! keychain after verifying the file's SHA-256 digest has not changed.

use std::collections::HashSet;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::vault_env_parse::{
    parse_dotenv, ParsedDotEnv, RowStatus, MAX_ENV_FILE_BYTES, MAX_ENV_ROWS,
};
use crate::vault_path_browse::{
    canonical_env_target_allowed, env_basename, expand_home, list_direct_env_files,
    suggest_scope_for_dir,
};
use crate::vault_routes::{
    index_build_native_reference, index_has_capacity, vault_index_lock, vault_load_index,
    vault_save_index, vault_upsert_record, vault_utc_now, VaultSecretBackend,
};

pub(crate) const PATH_PREVIEW: &str = "/v1/vault/import-env-preview";
pub(crate) const PATH_COMMIT: &str = "/v1/vault/import-env-commit";

#[derive(Deserialize)]
struct PathRequest {
    path: String,
}

#[derive(Deserialize)]
struct CommitRequest {
    path: String,
    content_digest: String,
    scope: String,
    keys: Vec<String>,
    #[serde(default)]
    overwrite: bool,
}

fn resolve_import_file(input: &str) -> Result<PathBuf, (u16, Value)> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err((400, json!({"ok": false, "error": "env_path_empty"})));
    }
    let path = expand_home(trimmed);
    let meta = match fs::metadata(&path) {
        Ok(meta) => meta,
        Err(_) => {
            return Err((
                404,
                json!({"ok": false, "error": "env_path_not_found", "detail": "No file or folder exists at that path. Check for typos — the path is case-sensitive."}),
            ));
        }
    };
    if meta.is_dir() {
        let candidates = list_direct_env_files(&path);
        if candidates.is_empty() {
            return Err((
                404,
                json!({"ok": false, "error": "env_file_not_found", "detail": "That folder has no .env file in it. Navigate into the folder that directly contains your .env, or enter the file path."}),
            ));
        }
        if let Some(exact) = candidates.iter().find(|(name, _, _)| name == ".env") {
            return Ok(exact.1.clone());
        }
        if candidates.len() == 1 {
            return Ok(candidates[0].1.clone());
        }
        let choices: Vec<Value> = candidates
            .into_iter()
            .map(|(name, candidate_path, byte_len)| {
                json!({
                    "name": name,
                    "path": candidate_path.to_string_lossy(),
                    "byte_len": byte_len,
                })
            })
            .collect();
        return Err((
            409,
            json!({
                "ok": false,
                "error": "multiple_env_files",
                "candidates": choices,
                "detail": "That folder has several .env files. Choose which one to import.",
            }),
        ));
    }
    if !meta.is_file() {
        return Err((400, json!({"ok": false, "error": "env_path_not_a_file"})));
    }
    let base = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or_default();
    if !env_basename(base) || !canonical_env_target_allowed(&path) {
        return Err((
            400,
            json!({"ok": false, "error": "env_file_name_invalid", "detail": "Vault imports .env files only — the file name must be .env or start with .env."}),
        ));
    }
    Ok(fs::canonicalize(&path).unwrap_or(path))
}

fn read_capped(path: &Path) -> Result<Zeroizing<Vec<u8>>, (u16, Value)> {
    let file = File::open(path).map_err(|_| {
        (
            403,
            json!({"ok": false, "error": "env_file_unreadable", "detail": "Guard could not read that file. Check its permissions."}),
        )
    })?;
    let mut bytes = Zeroizing::new(Vec::new());
    let limit = (MAX_ENV_FILE_BYTES + 1) as u64;
    file.take(limit).read_to_end(&mut bytes).map_err(|_| {
        (
            403,
            json!({"ok": false, "error": "env_file_unreadable", "detail": "Guard could not read that file. Check its permissions."}),
        )
    })?;
    if bytes.len() > MAX_ENV_FILE_BYTES {
        return Err((
            400,
            json!({"ok": false, "error": "env_file_too_large", "detail": format!("This file is larger than the {} KB import limit.", MAX_ENV_FILE_BYTES / 1024)}),
        ));
    }
    Ok(bytes)
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

fn item_result(
    key: &str,
    field: &str,
    parsed_ref: &crate::secret_reference::SecretReference,
    reference_digest: &str,
    status: &str,
    error_code: Option<&str>,
) -> Value {
    let mut item = json!({
        "name": key,
        "field": field,
        "reference": parsed_ref.to_string(),
        "reference_digest": reference_digest,
        "status": status,
    });
    if let Some(code) = error_code {
        item["error_code"] = Value::String(code.to_owned());
    }
    item
}

fn status_label(status: &RowStatus) -> &'static str {
    match status {
        RowStatus::Valid => "valid",
        RowStatus::InvalidKey => "invalid_key",
        RowStatus::InvalidTrailingText => "invalid_syntax",
        RowStatus::InvalidEmptyValue => "empty",
        RowStatus::InvalidControlChars => "control_chars",
        RowStatus::InvalidValueTooLarge => "oversized",
        RowStatus::SupersededDuplicate => "duplicate",
    }
}

fn load_and_parse(input: &str) -> Result<(PathBuf, String, ParsedDotEnv), (u16, Value)> {
    let file = resolve_import_file(input)?;
    let bytes = read_capped(&file)?;
    let digest = sha256_hex(&bytes);
    let content = Zeroizing::new(String::from_utf8(bytes.to_vec()).map_err(|_| {
        (
            400,
            json!({"ok": false, "error": "env_file_not_utf8", "detail": "That file is not valid UTF-8 text."}),
        )
    })?);
    let parsed = parse_dotenv(&content).map_err(|message| {
        (
            400,
            json!({"ok": false, "error": "env_parse_failed", "detail": message}),
        )
    })?;
    Ok((file, digest, parsed))
}

pub(crate) fn preview(body: &[u8]) -> (u16, Value) {
    let request: PathRequest = match serde_json::from_slice(body) {
        Ok(request) => request,
        Err(_) => {
            return (
                400,
                json!({"ok": false, "error": "vault_import_payload_invalid"}),
            );
        }
    };
    let (file, digest, parsed) = match load_and_parse(&request.path) {
        Ok(parsed) => parsed,
        Err(reply) => return reply,
    };
    let mut valid_count = 0usize;
    let mut duplicate_count = 0usize;
    let mut skipped_count = 0usize;
    let mut error_count = 0usize;
    let mut preview_rows = Vec::with_capacity(parsed.rows.len());
    for row in &parsed.rows {
        let label = status_label(&row.status);
        match label {
            "valid" => valid_count += 1,
            "duplicate" => duplicate_count += 1,
            "empty" => skipped_count += 1,
            _ => error_count += 1,
        }
        let mut item = json!({
            "id": row.id,
            "line": row.line_start,
            "raw_key": row.key,
            "normalized_name": row.key,
            "value_byte_length": row.value_byte_len,
            "status": label,
        });
        if let Some(reason) = &row.reason {
            item["reason"] = Value::String(reason.clone());
        }
        preview_rows.push(item);
    }
    let file_name = file
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(".env")
        .to_owned();
    let suggested_scope = file
        .parent()
        .map(suggest_scope_for_dir)
        .unwrap_or_else(|| "default".to_owned());

    (
        200,
        json!({
            "ok": true,
            "file_path": file.to_string_lossy(),
            "file_name": file_name,
            "file_byte_length": parsed.file_byte_length,
            "total_lines": parsed.total_lines,
            "file_digest": digest,
            "suggested_scope": suggested_scope,
            "rows": preview_rows,
            "valid_count": valid_count,
            "duplicate_count": duplicate_count,
            "skipped_count": skipped_count,
            "error_count": error_count,
        }),
    )
}

pub(crate) fn commit(
    guard_home: &Path,
    backend: &dyn VaultSecretBackend,
    body: &[u8],
) -> (u16, Value) {
    let request: CommitRequest = match serde_json::from_slice(body) {
        Ok(request) => request,
        Err(_) => {
            return (
                400,
                json!({"ok": false, "error": "vault_import_payload_invalid"}),
            );
        }
    };
    if request.keys.is_empty() || request.keys.len() > MAX_ENV_ROWS {
        return (
            400,
            json!({"ok": false, "error": "vault_import_no_keys_selected"}),
        );
    }
    if !backend.available() {
        return (
            503,
            json!({"ok": false, "error": "native_secret_store_unavailable", "backend": backend.backend_id()}),
        );
    }
    let (_file, digest, parsed) = match load_and_parse(&request.path) {
        Ok(parsed) => parsed,
        Err(reply) => return reply,
    };
    if digest != request.content_digest {
        return (
            409,
            json!({"ok": false, "error": "env_file_changed", "detail": "That file changed after the preview. Preview it again so you know exactly what will be imported."}),
        );
    }

    let wanted: HashSet<&str> = request.keys.iter().map(String::as_str).collect();
    let mut entries: Vec<(String, Zeroizing<String>)> = Vec::new();
    for row in &parsed.rows {
        if row.status == RowStatus::Valid && wanted.contains(row.key.as_str()) {
            entries.push((row.key.clone(), row.value.clone()));
        }
    }
    drop(parsed);
    if entries.is_empty() {
        return (
            400,
            json!({"ok": false, "error": "vault_import_no_keys_selected"}),
        );
    }

    let mut validated = Vec::with_capacity(entries.len());
    for (key, _) in &entries {
        let parsed_ref = match index_build_native_reference(&request.scope, key, "value") {
            Ok(parsed_ref) => parsed_ref,
            Err(_) => {
                return (
                    400,
                    json!({"ok": false, "error": "secret_reference_invalid"}),
                );
            }
        };
        let reference_digest = parsed_ref.canonical_digest();
        validated.push((parsed_ref, reference_digest));
    }

    let now = vault_utc_now();
    let _guard = vault_index_lock();
    let mut store = match vault_load_index(guard_home) {
        Ok(store) => store,
        Err(error) => return (500, json!({"ok": false, "error": error})),
    };
    let (mut imported, mut overwritten, mut skipped, mut failed) = (0usize, 0usize, 0usize, 0usize);
    let mut results = Vec::with_capacity(entries.len());
    let mut dirty = false;

    for ((key, value), (parsed_ref, reference_digest)) in entries.iter().zip(validated) {
        let indexed_before = store
            .references
            .iter()
            .any(|item| item.reference_digest == reference_digest);
        let field = parsed_ref.field.as_deref().unwrap_or("value");
        let native_exists = match backend.exists(&reference_digest) {
            Ok(exists) => exists,
            Err(error) if error == "native_secret_store_unavailable" => {
                if dirty {
                    let _ = vault_save_index(guard_home, &store);
                }
                return (
                    503,
                    json!({
                        "ok": false,
                        "error": error,
                        "backend": backend.backend_id(),
                        "scope": request.scope,
                        "imported_count": imported,
                        "overwritten_count": overwritten,
                        "skipped_count": skipped,
                        "failed_count": failed + 1,
                        "results": results,
                        "references": store.references,
                    }),
                );
            }
            Err(error) => {
                failed += 1;
                results.push(item_result(
                    key,
                    field,
                    &parsed_ref,
                    &reference_digest,
                    "error",
                    Some(&error),
                ));
                continue;
            }
        };
        if native_exists && !request.overwrite {
            if !indexed_before
                && vault_upsert_record(
                    &mut store,
                    &parsed_ref,
                    &reference_digest,
                    "env-import",
                    &now,
                )
                .is_ok()
            {
                dirty = true;
            }
            skipped += 1;
            results.push(item_result(
                key,
                field,
                &parsed_ref,
                &reference_digest,
                "skipped_existing",
                None,
            ));
            continue;
        }
        if !index_has_capacity(&store, &reference_digest) {
            failed += 1;
            results.push(item_result(
                key,
                field,
                &parsed_ref,
                &reference_digest,
                "error",
                Some("vault_index_full"),
            ));
            continue;
        }
        match backend.write(&reference_digest, value.as_str()) {
            Ok(()) => match vault_upsert_record(
                &mut store,
                &parsed_ref,
                &reference_digest,
                "env-import",
                &now,
            ) {
                Ok(_) => {
                    dirty = true;
                    let status = if native_exists {
                        overwritten += 1;
                        "overwritten"
                    } else {
                        imported += 1;
                        "imported"
                    };
                    results.push(item_result(
                        key,
                        field,
                        &parsed_ref,
                        &reference_digest,
                        status,
                        None,
                    ));
                }
                Err(error) => {
                    let _ = backend.delete(&reference_digest);
                    failed += 1;
                    results.push(item_result(
                        key,
                        field,
                        &parsed_ref,
                        &reference_digest,
                        "error",
                        Some(&error),
                    ));
                }
            },
            Err(error) => {
                if error == "native_secret_store_unavailable" {
                    if dirty {
                        let _ = vault_save_index(guard_home, &store);
                    }
                    return (
                        503,
                        json!({
                            "ok": false,
                            "error": error,
                            "backend": backend.backend_id(),
                            "scope": request.scope,
                            "imported_count": imported,
                            "overwritten_count": overwritten,
                            "skipped_count": skipped,
                            "failed_count": failed + 1,
                            "results": results,
                            "references": store.references,
                        }),
                    );
                }
                failed += 1;
                results.push(item_result(
                    key,
                    field,
                    &parsed_ref,
                    &reference_digest,
                    "error",
                    Some(&error),
                ));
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
                    "scope": request.scope,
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
            "scope": request.scope,
            "imported_count": imported,
            "overwritten_count": overwritten,
            "skipped_count": skipped,
            "failed_count": failed,
            "results": results,
            "references": store.references,
        }),
    )
}

#[cfg(test)]
#[path = "vault_path_import_tests.rs"]
mod tests;
