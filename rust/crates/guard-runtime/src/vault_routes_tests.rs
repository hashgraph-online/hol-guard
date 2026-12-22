use std::collections::HashMap;
use std::fs;
use std::sync::Mutex;

use serde_json::json;
use tempfile::TempDir;

use super::*;

struct MemoryBackend {
    available: bool,
    store: Mutex<HashMap<String, String>>,
    fail_delete_verify: bool,
    fail_exists_error: Option<&'static str>,
}

impl MemoryBackend {
    fn new(available: bool) -> Self {
        Self {
            available,
            store: Mutex::new(HashMap::new()),
            fail_delete_verify: false,
            fail_exists_error: None,
        }
    }
}

impl VaultSecretBackend for MemoryBackend {
    fn backend_id(&self) -> &'static str {
        if self.available {
            "test-native-store"
        } else {
            "unavailable"
        }
    }

    fn available(&self) -> bool {
        self.available
    }

    fn exists(&self, account: &str) -> Result<bool, String> {
        if !self.available {
            return Err("native_secret_store_unavailable".to_owned());
        }
        if let Some(error) = self.fail_exists_error {
            return Err(error.to_owned());
        }
        Ok(self.store.lock().unwrap().contains_key(account))
    }

    fn write(&self, account: &str, value: &str) -> Result<(), String> {
        if !self.available {
            return Err("native_secret_store_unavailable".to_owned());
        }
        self.store
            .lock()
            .unwrap()
            .insert(account.to_owned(), value.to_owned());
        Ok(())
    }

    fn delete(&self, account: &str) -> Result<(), String> {
        if !self.available {
            return Err("native_secret_store_unavailable".to_owned());
        }
        if !self.fail_delete_verify {
            self.store.lock().unwrap().remove(account);
        }
        Ok(())
    }
}

#[test]
fn import_env_writes_os_store_and_never_persists_or_returns_secret_values() {
    let dir = TempDir::new().unwrap();
    let backend = MemoryBackend::new(true);
    let synthetic_a = ["sample-val", "-alpha-01"].concat();
    let synthetic_b = ["sample-val", "-beta-02"].concat();
    let payload = serde_json::to_vec(&json!({
        "scope": "sample-project",
        "overwrite": false,
        "entries": [
            {"name": "API_KEY", "field": "value", "value": synthetic_a},
            {"name": "DB_PASSWORD", "field": "value", "value": synthetic_b}
        ]
    }))
    .unwrap();

    let (status, answer) = serve(dir.path(), &backend, "POST", PATH_IMPORT_ENV, &payload);
    assert_eq!(status, 200);
    assert_eq!(answer["ok"], true);
    assert_eq!(answer["imported_count"], 2);
    assert_eq!(answer["skipped_count"], 0);
    assert_eq!(answer["failed_count"], 0);

    let serialized = answer.to_string();
    assert!(!serialized.contains(&synthetic_a));
    assert!(!serialized.contains(&synthetic_b));

    let index_text = fs::read_to_string(dir.path().join("vault/references.v1.json")).unwrap();
    assert!(!index_text.contains(&synthetic_a));
    assert!(!index_text.contains(&synthetic_b));
    assert!(index_text.contains("guard-secret://native/sample-project/API_KEY#value"));
    assert_eq!(backend.store.lock().unwrap().len(), 2);

    // Re-importing with overwrite=false skips existing entries without touching values.
    let updated_a = ["sample-val", "-updated-99"].concat();
    let skip_payload = serde_json::to_vec(&json!({
        "scope": "sample-project",
        "overwrite": false,
        "entries": [
            {"name": "API_KEY", "field": "value", "value": updated_a}
        ]
    }))
    .unwrap();
    let (status, skip_answer) = serve(dir.path(), &backend, "POST", PATH_IMPORT_ENV, &skip_payload);
    assert_eq!(status, 200);
    assert_eq!(skip_answer["skipped_count"], 1);
    assert_eq!(skip_answer["imported_count"], 0);
    let digest = SecretReference::parse("guard-secret://native/sample-project/API_KEY#value")
        .unwrap()
        .canonical_digest();
    assert_eq!(
        backend.store.lock().unwrap().get(&digest),
        Some(&synthetic_a)
    );

    // Re-importing with overwrite=true replaces the stored value cleanly.
    let overwrite_payload = serde_json::to_vec(&json!({
        "scope": "sample-project",
        "overwrite": true,
        "entries": [
            {"name": "API_KEY", "field": "value", "value": updated_a}
        ]
    }))
    .unwrap();
    let (status, ow_answer) = serve(
        dir.path(),
        &backend,
        "POST",
        PATH_IMPORT_ENV,
        &overwrite_payload,
    );
    assert_eq!(status, 200);
    assert_eq!(ow_answer["overwritten_count"], 1);
    assert_eq!(backend.store.lock().unwrap().get(&digest), Some(&updated_a));
    assert!(!ow_answer.to_string().contains(&updated_a));
}

#[test]
fn import_env_rejects_invalid_references_duplicates_control_chars_and_unavailable_store() {
    let dir = TempDir::new().unwrap();
    let backend = MemoryBackend::new(true);

    // Control characters rejected without echoing value.
    let bad_ctrl = serde_json::to_vec(&json!({
        "scope": "sample",
        "entries": [{"name": "MULTILINE", "value": "line1\nline2"}]
    }))
    .unwrap();
    let (status, answer) = serve(dir.path(), &backend, "POST", PATH_IMPORT_ENV, &bad_ctrl);
    assert_eq!(status, 400);
    assert_eq!(answer["error"], "native_secret_store_invalid");
    assert!(!answer.to_string().contains("line1"));

    // Duplicate entry names in one batch rejected.
    let dup = serde_json::to_vec(&json!({
        "scope": "sample",
        "entries": [
            {"name": "TOKEN", "value": "val-one"},
            {"name": "TOKEN", "value": "val-two"}
        ]
    }))
    .unwrap();
    let (status, answer) = serve(dir.path(), &backend, "POST", PATH_IMPORT_ENV, &dup);
    assert_eq!(status, 400);
    assert_eq!(answer["error"], "vault_import_duplicate_name");

    // Path traversal or reserved "latest" rejected.
    let traversal = serde_json::to_vec(&json!({
        "scope": "../escape",
        "entries": [{"name": "TOKEN", "value": "val-one"}]
    }))
    .unwrap();
    let (status, answer) = serve(dir.path(), &backend, "POST", PATH_IMPORT_ENV, &traversal);
    assert_eq!(status, 400);
    assert_eq!(answer["error"], "secret_reference_invalid");

    // Unavailable OS store fails closed with 503 and writes nothing to disk.
    let offline = MemoryBackend::new(false);
    let valid = serde_json::to_vec(&json!({
        "scope": "sample",
        "entries": [{"name": "TOKEN", "value": "val-one"}]
    }))
    .unwrap();
    let (status, answer) = serve(dir.path(), &offline, "POST", PATH_IMPORT_ENV, &valid);
    assert_eq!(status, 503);
    assert_eq!(answer["error"], "native_secret_store_unavailable");
    assert!(!dir.path().join("vault/references.v1.json").exists());
}

#[test]
fn delete_verifies_native_absence_and_rejects_hosted_origin_routes() {
    let dir = TempDir::new().unwrap();
    let mut backend = MemoryBackend::new(true);
    let payload = serde_json::to_vec(&json!({
        "scope": "sample",
        "entries": [{"name": "TOKEN", "value": "val-one"}]
    }))
    .unwrap();
    let (status, _) = serve(dir.path(), &backend, "POST", PATH_IMPORT_ENV, &payload);
    assert_eq!(status, 200);

    // Verify reports "available" without returning a value.
    let lookup = serde_json::to_vec(&json!({
        "reference": "guard-secret://native/sample/TOKEN#value"
    }))
    .unwrap();
    let (status, verify) = serve(dir.path(), &backend, "POST", PATH_VERIFY, &lookup);
    assert_eq!(status, 200);
    assert_eq!(verify["state"], "available");
    assert!(!verify.to_string().contains("val-one"));

    // Failed delete verification fails closed and keeps the index entry.
    backend.fail_delete_verify = true;
    let (status, failed) = serve(dir.path(), &backend, "POST", PATH_DELETE, &lookup);
    assert_eq!(status, 500);
    assert_eq!(
        failed["error"],
        "native_secret_store_delete_verification_failed"
    );

    // Successful delete verifies absence and removes from index.
    backend.fail_delete_verify = false;
    let (status, deleted) = serve(dir.path(), &backend, "POST", PATH_DELETE, &lookup);
    assert_eq!(status, 200);
    assert_eq!(deleted["deleted"], true);
    assert_eq!(deleted["verified_absent"], true);
    assert_eq!(deleted["references"].as_array().unwrap().len(), 0);

    // Security boundary: vault routes are local-only, never hosted dashboard APIs.
    assert!(crate::daemon_route_paths::requires_header_token(
        PATH_IMPORT_ENV
    ));
    assert!(crate::daemon_route_paths::local_surface_session_allowed(
        "POST",
        PATH_IMPORT_ENV
    ));
    assert!(!crate::daemon_route_paths::hosted_dashboard_api_path(
        PATH_IMPORT_ENV
    ));
    assert!(!crate::daemon_route_paths::hosted_dashboard_api_path(
        PATH_REFERENCES
    ));

    // Security boundary: agent-relayed approval-link sessions cannot read or
    // modify Vault references, while standard dashboard sessions can.
    let bound_claims = guard_contracts::DaemonSessionClaimsV1 {
        surface: Some("approval-center".to_owned()),
        request_id: Some("req-1".to_owned()),
        ..Default::default()
    };
    let bound_verdict = crate::daemon_route_session::session_authorize(
        &crate::daemon_route_session::SessionRequest {
            method: "GET",
            path: PATH_REFERENCES,
            claims: &bound_claims,
            payload: None,
            header_nonce: None,
            request_origin: Some("http://127.0.0.1:5474"),
        },
    );
    assert!(matches!(
        bound_verdict,
        guard_contracts::DaemonRoutePayloadV1::SessionAuthorize { allowed: false, .. }
    ));

    let dashboard_claims = guard_contracts::DaemonSessionClaimsV1 {
        surface: Some("dashboard".to_owned()),
        ..Default::default()
    };
    let dashboard_verdict = crate::daemon_route_session::session_authorize(
        &crate::daemon_route_session::SessionRequest {
            method: "GET",
            path: PATH_REFERENCES,
            claims: &dashboard_claims,
            payload: None,
            header_nonce: None,
            request_origin: Some("http://127.0.0.1:5474"),
        },
    );
    assert!(matches!(
        dashboard_verdict,
        guard_contracts::DaemonRoutePayloadV1::SessionAuthorize { allowed: true, .. }
    ));

    // Existence-check errors fail closed instead of silently overwriting.
    let mut err_backend = MemoryBackend::new(true);
    err_backend.fail_exists_error = Some("native_secret_store_integrity_failed");
    let (status, answer) = serve(dir.path(), &err_backend, "POST", PATH_IMPORT_ENV, &payload);
    assert_eq!(status, 200);
    assert_eq!(answer["failed_count"], 1);
    assert_eq!(answer["imported_count"], 0);
    assert_eq!(err_backend.store.lock().unwrap().len(), 0);
}
