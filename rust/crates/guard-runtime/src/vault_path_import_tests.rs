use std::collections::HashMap;
use std::fs;
use std::sync::Mutex;

use serde_json::json;

use crate::vault_path_browse::{browse, PATH_BROWSE};
use crate::vault_path_import::{commit, preview, PATH_COMMIT, PATH_PREVIEW};
use crate::vault_routes::{owns, VaultSecretBackend};

struct MemoryBackend {
    available: bool,
    fail_exists: bool,
    entries: Mutex<HashMap<String, String>>,
}

impl MemoryBackend {
    fn new() -> Self {
        Self {
            available: true,
            fail_exists: false,
            entries: Mutex::new(HashMap::new()),
        }
    }
}

impl VaultSecretBackend for MemoryBackend {
    fn backend_id(&self) -> &'static str {
        "macos-keychain"
    }

    fn available(&self) -> bool {
        self.available
    }

    fn exists(&self, account: &str) -> Result<bool, String> {
        if self.fail_exists {
            return Err("native_secret_store_unavailable".to_owned());
        }
        Ok(self.entries.lock().unwrap().contains_key(account))
    }

    fn write(&self, account: &str, value: &str) -> Result<(), String> {
        self.entries
            .lock()
            .unwrap()
            .insert(account.to_owned(), value.to_owned());
        Ok(())
    }

    fn delete(&self, account: &str) -> Result<(), String> {
        self.entries.lock().unwrap().remove(account);
        Ok(())
    }
}

#[test]
fn routes_are_owned_by_vault() {
    assert!(owns("POST", PATH_BROWSE));
    assert!(owns("POST", PATH_PREVIEW));
    assert!(owns("POST", PATH_COMMIT));
    assert!(!owns("GET", PATH_BROWSE));
}

#[test]
fn browse_surfaces_hidden_env_files_and_skips_non_env_and_node_modules() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join(".env"), "ALPHA=1\n").unwrap();
    fs::write(dir.path().join(".env.local"), "BETA=2\n").unwrap();
    fs::write(dir.path().join("README.md"), "ignore\n").unwrap();
    fs::create_dir(dir.path().join("node_modules")).unwrap();
    fs::create_dir(dir.path().join(".git")).unwrap();
    let app = dir.path().join("web-app");
    fs::create_dir(&app).unwrap();
    fs::write(app.join(".env"), "GAMMA=3\n").unwrap();

    let payload = serde_json::to_vec(&json!({"path": dir.path().to_string_lossy()})).unwrap();
    let (status, answer) = browse(&payload);
    assert_eq!(status, 200);
    let env_names: Vec<&str> = answer["env_files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["name"].as_str().unwrap())
        .collect();
    assert_eq!(env_names, vec![".env", ".env.local"]);
    let dirs = answer["directories"].as_array().unwrap();
    assert_eq!(dirs.len(), 1);
    assert_eq!(dirs[0]["name"], "web-app");
    assert_eq!(dirs[0]["has_env"], true);
}

#[test]
fn preview_never_exposes_secret_values_and_handles_multiple_env_files() {
    let dir = tempfile::tempdir().unwrap();
    let env_file = dir.path().join(".env");
    let secret_value = "synthetic-preview-sentinel-value-9182";
    fs::write(&env_file, format!("API_KEY={secret_value}\nEMPTY_KEY=\n")).unwrap();

    let payload = serde_json::to_vec(&json!({"path": dir.path().to_string_lossy()})).unwrap();
    let (status, answer) = preview(&payload);
    assert_eq!(status, 200);
    assert!(!answer.to_string().contains(secret_value));
    assert_eq!(answer["valid_count"], 1);
    assert_eq!(answer["skipped_count"], 1);
    assert_eq!(answer["rows"][0]["normalized_name"], "API_KEY");
    assert_eq!(answer["rows"][0]["value_byte_length"], secret_value.len());

    // Multiple variants without exact .env return 409 with candidate list.
    fs::remove_file(&env_file).unwrap();
    fs::write(dir.path().join(".env.dev"), "A=1\n").unwrap();
    fs::write(dir.path().join(".env.prod"), "B=2\n").unwrap();
    let (status, conflict) = preview(&payload);
    assert_eq!(status, 409);
    assert_eq!(conflict["error"], "multiple_env_files");
    assert_eq!(conflict["candidates"].as_array().unwrap().len(), 2);
}

#[test]
fn preview_rejects_non_env_files_and_symlinks_to_non_env_targets() {
    let dir = tempfile::tempdir().unwrap();
    let plain = dir.path().join("notes.txt");
    fs::write(&plain, "A=1\n").unwrap();
    let payload = serde_json::to_vec(&json!({"path": plain.to_string_lossy()})).unwrap();
    let (status, answer) = preview(&payload);
    assert_eq!(status, 400);
    assert_eq!(answer["error"], "env_file_name_invalid");

    #[cfg(unix)]
    {
        let link = dir.path().join(".env");
        std::os::unix::fs::symlink(&plain, &link).unwrap();
        let payload = serde_json::to_vec(&json!({"path": link.to_string_lossy()})).unwrap();
        let (status, answer) = preview(&payload);
        assert_eq!(status, 400);
        assert_eq!(answer["error"], "env_file_name_invalid");
    }
}

#[test]
fn commit_seals_selected_keys_enforces_digest_and_respects_overwrite() {
    let guard_home = tempfile::tempdir().unwrap();
    let project = tempfile::tempdir().unwrap();
    let env_file = project.path().join(".env");
    fs::write(&env_file, "FIRST=alpha-1\nSECOND=beta-2\n").unwrap();

    let preview_body = serde_json::to_vec(&json!({"path": env_file.to_string_lossy()})).unwrap();
    let (status, prev) = preview(&preview_body);
    assert_eq!(status, 200);
    let digest = prev["file_digest"].as_str().unwrap().to_owned();

    let backend = MemoryBackend::new();
    let commit_body = serde_json::to_vec(&json!({
        "path": env_file.to_string_lossy(),
        "content_digest": digest,
        "scope": "my-app",
        "keys": ["FIRST"],
        "overwrite": false,
    }))
    .unwrap();
    let (status, answer) = commit(guard_home.path(), &backend, &commit_body);
    assert_eq!(status, 200);
    assert_eq!(answer["imported_count"], 1);
    assert_eq!(answer["scope"], "my-app");
    assert_eq!(answer["results"][0]["name"], "FIRST");
    assert_eq!(answer["results"][0]["field"], "value");
    assert!(answer["results"][0]["reference"]
        .as_str()
        .unwrap()
        .contains("my-app/FIRST#value"));
    assert_eq!(backend.entries.lock().unwrap().len(), 1);

    // Repeat with overwrite=false skips safely.
    let (status, skip_answer) = commit(guard_home.path(), &backend, &commit_body);
    assert_eq!(status, 200);
    assert_eq!(skip_answer["skipped_count"], 1);
    assert_eq!(skip_answer["imported_count"], 0);

    // Repeat with overwrite=true replaces cleanly.
    let overwrite_body = serde_json::to_vec(&json!({
        "path": env_file.to_string_lossy(),
        "content_digest": prev["file_digest"],
        "scope": "my-app",
        "keys": ["FIRST"],
        "overwrite": true,
    }))
    .unwrap();
    let (status, ow_answer) = commit(guard_home.path(), &backend, &overwrite_body);
    assert_eq!(status, 200);
    assert_eq!(ow_answer["overwritten_count"], 1);

    // Modifying the file after preview triggers 409 TOCTOU rejection.
    fs::write(&env_file, "FIRST=changed\n").unwrap();
    let (status, stale) = commit(guard_home.path(), &backend, &commit_body);
    assert_eq!(status, 409);
    assert_eq!(stale["error"], "env_file_changed");

    // Backend exists failure fails closed with 503.
    let failing = MemoryBackend {
        available: true,
        fail_exists: true,
        entries: Mutex::new(HashMap::new()),
    };
    let (_, prev2) = preview(&preview_body);
    let body2 = serde_json::to_vec(&json!({
        "path": env_file.to_string_lossy(),
        "content_digest": prev2["file_digest"],
        "scope": "my-app",
        "keys": ["FIRST"],
        "overwrite": false,
    }))
    .unwrap();
    let (status, err) = commit(guard_home.path(), &failing, &body2);
    assert_eq!(status, 503);
    assert_eq!(err["error"], "native_secret_store_unavailable");
}

#[cfg(unix)]
#[test]
fn symlink_env_to_dot_env_suffix_round_trips_preview_and_commit() {
    let guard_home = tempfile::tempdir().unwrap();
    let project = tempfile::tempdir().unwrap();
    let target = project.path().join("shared.env");
    fs::write(&target, "LINKED_KEY=linked-value-7\n").unwrap();
    let link = project.path().join(".env");
    std::os::unix::fs::symlink(&target, &link).unwrap();

    let preview_body = serde_json::to_vec(&json!({"path": link.to_string_lossy()})).unwrap();
    let (status, prev) = preview(&preview_body);
    assert_eq!(status, 200);
    let returned_path = prev["file_path"].as_str().unwrap();

    let backend = MemoryBackend::new();
    let commit_body = serde_json::to_vec(&json!({
        "path": returned_path,
        "content_digest": prev["file_digest"],
        "scope": "linked-app",
        "keys": ["LINKED_KEY"],
        "overwrite": false,
    }))
    .unwrap();
    let (status, answer) = commit(guard_home.path(), &backend, &commit_body);
    assert_eq!(status, 200);
    assert_eq!(answer["imported_count"], 1);
}

#[test]
fn browse_supports_server_side_query_and_reports_truncation() {
    let dir = tempfile::tempdir().unwrap();
    for idx in 0..205 {
        fs::create_dir(dir.path().join(format!("dir-{idx:03}"))).unwrap();
    }
    fs::create_dir(dir.path().join("zzz-target-project")).unwrap();

    let full_req = serde_json::to_vec(&json!({"path": dir.path().to_string_lossy()})).unwrap();
    let (status, full) = browse(&full_req);
    assert_eq!(status, 200);
    assert_eq!(full["directories_truncated"], true);
    assert_eq!(full["total_directories"], 206);

    let filtered_req = serde_json::to_vec(&json!({
        "path": dir.path().to_string_lossy(),
        "query": "zzz-target",
    }))
    .unwrap();
    let (status, filtered) = browse(&filtered_req);
    assert_eq!(status, 200);
    assert_eq!(filtered["directories_truncated"], false);
    let dirs = filtered["directories"].as_array().unwrap();
    assert_eq!(dirs.len(), 1);
    assert_eq!(dirs[0]["name"], "zzz-target-project");
}
