use std::fs;
use std::path::{Path, PathBuf};

use base64::{engine::general_purpose::STANDARD, Engine};
use guard_policy_snapshot::local_authority_integrity::sign_local_authority_payload;
use serde_json::{json, Value};

use super::dispatch;
use super::inspect::sha256_hex;
use super::publication::Call;
use super::publication_io::write_private;
use crate::codex_hook_key;
use crate::test_paths::absolute;

pub(super) struct Home(pub(super) PathBuf);

impl Home {
    pub(super) fn new() -> Self {
        let root = std::env::temp_dir().join(format!(
            "publication-repair-plan-{}-{}",
            std::process::id(),
            crate::unique_nanos::unique_nanos()
        ));
        fs::create_dir_all(root.join("guard/managed/codex")).unwrap();
        fs::create_dir_all(root.join("home/.codex")).unwrap();
        Self(super::inspect::resolve_lenient(&root))
    }

    pub(super) fn guard(&self) -> PathBuf {
        self.0.join("guard")
    }

    pub(super) fn config(&self) -> PathBuf {
        self.0
            .join(crate::test_paths::native("home/.codex/config.toml"))
    }

    pub(super) fn change(&self) -> Value {
        let (manifest, _) = Call::targets(&self.guard(), &self.config().to_string_lossy());
        json!({
            "path": manifest.to_string_lossy(),
            "before": null,
            "after": STANDARD.encode(b"{}\n"),
            "before_mode": 0o600,
            "after_mode": 0o600,
            "kind": "binding",
            "no_follow": true,
        })
    }

    pub(super) fn files(&self) -> Vec<Value> {
        let (_, receipt) = Call::targets(&self.guard(), &self.config().to_string_lossy());
        let secret = self
            .guard()
            .join(crate::test_paths::native("managed/codex/hook-manifest.key"));
        let mut files = vec![self.change()];
        for path in [secret, receipt, self.config()] {
            files.push(dependency(&path));
        }
        files
    }

    fn ask(&self, operation: &str, files: Vec<Value>) -> Result<Value, String> {
        dispatch(&json!({
            "op": "publication_repair_plan",
            "home": self.guard().to_string_lossy(),
            "config": self.config().to_string_lossy(),
            "operation_id": operation,
            "change": self.change(),
            "files": files,
            "native_runtime": null,
            "verification_workspace": null,
        }))
        .map_err(|error| format!("{error:?}"))
        .and_then(|answer| match answer.get("error") {
            Some(error) => Err(error.to_string()),
            None => Ok(answer["value"].clone()),
        })
    }

    fn verify(&self, files: Vec<Value>) -> Value {
        dispatch(&json!({
            "op": "publication_repair_plan",
            "home": self.guard(),
            "config": self.config(),
            "operation_id": OPERATION,
            "change": files[0],
            "files": files,
            "verify_before": true,
        }))
        .unwrap()
    }

    fn live_files(&self) -> Vec<Value> {
        let home = self.guard();
        let config = self.config();
        let config_bytes = b"fixture config";
        write_private(&config, config_bytes, &mut Vec::new()).unwrap();
        let home_text = home.to_str().unwrap();
        codex_hook_key::answer("key_ensure", home_text).unwrap();
        let key = codex_hook_key::read_matching(home_text, None, None).unwrap();
        let generated_at = "2026-07-17T12:00:00+00:00";
        let mut manifest = json!({
            "schema_version": 2,
            "harness": "codex",
            "installation_id": key.installation_id,
            "generated_at": generated_at,
            "context": {"guard_home": home},
            "config": {"scope": "global", "target": config},
        });
        let signed = sign_local_authority_payload(
            &manifest,
            key.key.as_slice(),
            &key.key_id,
            "codex-managed-hook-manifest",
            generated_at,
        )
        .unwrap();
        manifest["authentication"] = json!({
            "algorithm": "hmac-sha256",
            "integrity_version": signed.integrity_version,
            "payload_hash": signed.payload_hash,
            "payload_mac": signed.payload_mac,
            "integrity_key_id": signed.integrity_key_id,
            "signed_at": signed.signed_at,
        });
        let manifest_bytes = STANDARD.encode(serde_json::to_vec(&manifest).unwrap());
        let built = dispatch(&json!({
            "op": "publication_receipt_build",
            "home": home,
            "config": config,
            "config_bytes": STANDARD.encode(config_bytes),
            "manifest_bytes": manifest_bytes,
        }))
        .unwrap();
        let (_, receipt) = Call::targets(&home, &config.to_string_lossy());
        write_private(
            &receipt,
            built["value"].as_str().expect("sealed receipt").as_bytes(),
            &mut Vec::new(),
        )
        .unwrap();
        let mut files = self.files();
        files[0]["after"] = json!(manifest_bytes);
        for file in &mut files[1..] {
            let bytes = fs::read(file["path"].as_str().unwrap()).unwrap();
            file["expected_digest"] = json!(sha256_hex(&bytes));
        }
        files
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub(super) fn dependency(path: &Path) -> Value {
    json!({
        "path": path.to_string_lossy(),
        "before": null,
        "after": null,
        "before_mode": 0o600,
        "after_mode": 0o600,
        "kind": "binding",
        "no_follow": true,
        "expected_digest": sha256_hex(path.to_string_lossy().as_bytes()),
    })
}

pub(super) const OPERATION: &str = "1b4e28ba-2fa1-41d2-883f-0016d3cca427";

#[cfg(unix)]
#[test]
fn the_launcher_binds_an_exact_repair_verifier_without_publishing() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let home = Home::new();
    let runtime = home.0.join("native-verifier");
    let bytes = b"#!/bin/sh\nexit 99\n";
    fs::write(&runtime, bytes).unwrap();
    fs::set_permissions(&runtime, fs::Permissions::from_mode(0o700)).unwrap();
    let meta = fs::metadata(&runtime).unwrap();
    let manifest_files = home.live_files();
    let request = json!({
        "schema": "codex-hook-authority-record.v1",
        "op": "bind_repair_verification",
        "payload": {
            "plan": {
                "home": home.guard(),
                "config": home.config(),
                "operation_id": OPERATION,
                "change": manifest_files[0],
                "files": manifest_files,
            },
            "native_runtime": {
                "path": runtime,
                "size": meta.len(),
                "mtime_ns": meta.mtime() * 1_000_000_000 + meta.mtime_nsec(),
                "sha256": sha256_hex(bytes),
            },
            "verification_workspace": home.0,
            "now": 100.0,
            "deadline": 105.0,
        },
    });
    let ask = |request| crate::codex_hook_authority_record::ask(request).unwrap();
    let answer = ask(request.clone());
    let bound = &answer["payload"];
    assert_eq!(
        bound["native_runtime"],
        request["payload"]["native_runtime"]
    );
    assert_eq!(bound["verification_workspace"], json!(home.0));
    let pins = bound["files"].as_array().unwrap();
    assert_eq!(pins.len(), manifest_files.len() + 1);
    let manifest = manifest_files[0]["path"].as_str().unwrap();
    assert!(!Path::new(manifest).exists());
    assert_eq!(fs::read(&runtime).unwrap(), bytes);

    let mut shared = request.clone();
    shared["payload"]["plan"]["files"] = bound["files"].clone();
    assert_eq!(ask(shared)["payload"], *bound);

    let mut wrong = request.clone();
    wrong["payload"]["native_runtime"]["sha256"] = json!("0".repeat(64));
    assert_eq!(
        ask(wrong)["artifact_error"]["transition"],
        "native_runtime_generation_changed"
    );
    write_private(&home.config(), b"changed fixture config", &mut Vec::new()).unwrap();
    assert!(ask(request)["artifact_error"].is_object());
    assert!(!Path::new(manifest).exists());
}

#[test]
fn a_restore_of_the_missing_manifest_answers_its_subject() {
    let home = Home::new();
    let answer = home.ask(OPERATION, home.files()).unwrap();
    let payload = &answer["payload"];
    assert_eq!(
        payload["schema"],
        "hol-guard.codex-authority-repair-plan.v1"
    );
    assert_eq!(payload["action"], "apps.repair.codex-authority");
    assert_eq!(payload["operation_id"], OPERATION);
    assert_eq!(payload["files"].as_array().map(Vec::len), Some(4));
    assert!(payload.get("native_runtime").is_none());
    let subject = answer["subject"].as_str().unwrap();
    assert!(subject.starts_with(&format!("codex-authority-repair:{OPERATION}:")));
}

#[test]
fn a_verified_plan_refuses_a_replaced_manifest_before_reading_the_receipt() {
    let home = Home::new();
    let files = home.files();
    fs::write(files[0]["path"].as_str().unwrap(), b"replacement").unwrap();
    let answer = home.verify(files);
    assert_eq!(answer["error"]["transition"], "generation_changed");
}

#[test]
fn a_verified_plan_matches_an_authenticated_receipt_without_returning_it() {
    let home = Home::new();
    let files = home.live_files();
    let manifest_path = PathBuf::from(files[0]["path"].as_str().unwrap());
    let answer = home.verify(files);
    assert_eq!(answer["ok"], true, "{answer}");
    assert_eq!(answer["value"]["before_verified"], true);
    assert_eq!(answer["value"].as_object().unwrap().len(), 3);
    assert_eq!(answer["events"], json!([]));
    assert!(!manifest_path.exists());
}

#[test]
fn a_verified_plan_refuses_a_manifest_different_from_its_authenticated_receipt() {
    let home = Home::new();
    let mut files = home.live_files();
    files[0]["after"] = json!(STANDARD.encode(b"unrelated plan manifest"));
    let answer = home.verify(files);
    assert_eq!(
        answer["error"]["transition"], "authority_repair_request_plan_invalid",
        "{answer}"
    );
}

#[test]
fn a_verified_plan_rechecks_runtime_metadata_after_authenticating_the_receipt() {
    use std::time::{Duration, UNIX_EPOCH};

    use super::{publication_receipt, publication_repair_plan::checked_before, Ask};
    use crate::codex_hook_file_identity_op::FileFacts;

    let home = Home::new();
    let mut files = home.live_files();
    let runtime_path = home.0.join("runtime");
    let bytes = b"fixture runtime";
    write_private(&runtime_path, bytes, &mut Vec::new()).unwrap();
    let metadata = fs::metadata(&runtime_path).unwrap();
    let modified = metadata.modified().unwrap();
    let mtime_ns = u64::try_from(modified.duration_since(UNIX_EPOCH).unwrap().as_nanos()).unwrap();
    let digest = sha256_hex(bytes);
    let owner = FileFacts::of(&runtime_path, &metadata).uid;
    let mut runtime = dependency(&runtime_path);
    runtime["expected_digest"] = json!(digest);
    runtime["artifact_identity"] = json!({"size": bytes.len(), "owner_uid": owner});
    files.push(runtime);
    let request = json!({
        "home": home.guard(),
        "config": home.config(),
        "operation_id": OPERATION,
        "change": files[0],
        "files": files,
        "native_runtime": {
            "path": runtime_path,
            "size": bytes.len(),
            "mtime_ns": mtime_ns,
            "sha256": digest,
        },
        "verification_workspace": home.0,
    });
    let args = request.as_object().unwrap();
    let ask = Ask::parse(args).unwrap();
    let result = checked_before(args, &ask, "generation_changed", |call| {
        let receipt = publication_receipt::load(call)?;
        fs::OpenOptions::new()
            .write(true)
            .open(&runtime_path)
            .unwrap()
            .set_modified(modified + Duration::from_secs(5))
            .unwrap();
        Ok(receipt)
    });
    let fault = result.expect_err("the bound runtime timestamp changed");
    assert_eq!(
        fault.to_json()["transition"],
        "native_runtime_generation_changed"
    );
    assert_eq!(fs::read(runtime_path).unwrap(), bytes);
}

#[test]
fn a_noncanonical_operation_is_refused() {
    let home = Home::new();
    let error = home
        .ask(&OPERATION.to_uppercase(), home.files())
        .unwrap_err();
    assert!(error.contains("authority_repair_plan_invalid"), "{error}");
}

#[test]
fn a_plan_without_the_config_dependency_is_refused() {
    let home = Home::new();
    let mut files = home.files();
    files.pop();
    let error = home.ask(OPERATION, files).unwrap_err();
    assert!(error.contains("authority_repair_plan_invalid"), "{error}");
}

#[test]
fn a_dependency_that_writes_bytes_is_refused() {
    let home = Home::new();
    let mut files = home.files();
    files[1]["after"] = json!(STANDARD.encode(b"x"));
    let error = home.ask(OPERATION, files).unwrap_err();
    assert!(error.contains("authority_repair_plan_invalid"), "{error}");
}

fn merge(previous: &Value, change: &Value) -> Result<Value, String> {
    dispatch(&json!({
        "op": "publication_merge_dependency",
        "previous": previous,
        "change": change,
    }))
    .map_err(|error| format!("{error:?}"))
    .and_then(|answer| match answer.get("error") {
        Some(error) => Err(error.to_string()),
        None => Ok(answer["value"].clone()),
    })
}

fn artifact(role: &str, invocation: Option<Value>) -> Value {
    let mut item = dependency(Path::new(&absolute("/opt/guard/bin/runtime")));
    item["artifact_identity"] = json!({ "size": 10, "owner_uid": 0, "role": role });
    if let Some(invocation) = invocation {
        item["invocation_identity"] = invocation;
    }
    item
}

#[test]
fn two_roles_of_one_artifact_merge_with_the_one_invocation_contract() {
    let contract = json!({ "path": absolute("/usr/bin/runtime"), "mode": 0o755 });
    let merged = merge(
        &artifact("bridge", None),
        &artifact("launch_runtime", Some(contract.clone())),
    )
    .unwrap();
    assert_eq!(merged["artifact_identity"]["role"], "artifact");
    assert_eq!(merged["invocation_identity"], contract);
    let same = artifact("bridge", None);
    assert_eq!(merge(&same, &same).unwrap()["same"], true);
}

#[test]
fn different_invocation_contracts_or_bytes_do_not_merge() {
    let one = artifact("bridge", Some(json!({ "path": "/a" })));
    let two = artifact("launch_runtime", Some(json!({ "path": "/b" })));
    assert!(merge(&one, &two)
        .unwrap_err()
        .contains("adapter_preparation_generation_conflict"));
    let mut written = artifact("bridge", None);
    written["after"] = json!(STANDARD.encode(b"x"));
    let error = merge(&artifact("bridge", None), &written).unwrap_err();
    assert!(error.contains("adapter_preparation_generation_conflict"));
}

#[test]
fn legacy_inverse_is_read_only_and_bound_to_the_approved_subject() {
    let home = Home::new();
    let files = home.live_files();
    let verified = home.verify(files.clone());
    let mut request = json!({
        "schema":"codex-hook-authority-record.v1",
        "op":"plan_repair_inverse",
        "payload":{
            "home":home.guard(), "config":home.config(), "operation_id":OPERATION,
            "files":files, "change":files[0], "publication":3.5,
            "subject":verified["value"]["subject"]
        }
    });
    let ask = |request| crate::codex_hook_authority_record::ask(request).unwrap();
    let answer = ask(request.clone());
    let fields = &answer["prepare"];
    assert_eq!(fields["repair_plan"], verified["value"]["payload"]);
    assert_eq!(fields["after_manifest"], files[0]["after"]);
    assert_eq!(fields["before_manifest"], Value::Null);
    assert_eq!(fields["before_config"], fields["after_config"]);
    assert_eq!(fields["before_receipt"], fields["after_receipt"]);
    assert_eq!(fields["repair_publication_monotonic"], 3.5);
    assert!(fields.get("operation_id").is_none() && fields.get("home").is_none());
    request["payload"]["subject"] = json!("different");
    assert_eq!(
        ask(request)["artifact_error"]["transition"],
        "authority_repair_authorization_invalid"
    );
    assert!(!PathBuf::from(files[0]["path"].as_str().unwrap()).exists());
    assert!(!super::publication::Call::record_path(&home.guard()).exists());
}

#[test]
fn publication_writes_only_after_the_inverse_and_the_exact_claim_are_confirmed() {
    let home = Home::new();
    let files = home.live_files();
    let manifest = PathBuf::from(files[0]["path"].as_str().unwrap());
    let verified = home.verify(files.clone());
    let mut request = json!({
        "op": "publication_repair_claim",
        "grant_id": format!("publish-{}", crate::unique_nanos::unique_nanos()),
        "subject": verified["value"]["subject"],
        "owner_operation_id": OPERATION, "owner_pid": 7,
        "deadline": 12.5, "retirement": 60.0, "now": 0.0,
        "home": home.guard(), "config": home.config(), "operation_id": OPERATION,
        "change": files[0], "files": files,
    });
    assert_eq!(dispatch(&request).unwrap()["ok"], true);
    request["op"] = json!("publication_repair_publish");
    request["prepare_inverse"] = json!(true);
    request["publication"] = json!(4.5);
    request["owner_pid"] = json!(8);
    assert_eq!(
        dispatch(&request).unwrap()["error"]["transition"],
        "authority_repair_authorization_invalid"
    );
    request["owner_pid"] = json!(7);
    let answer = dispatch(&request).unwrap();
    assert_eq!(answer["ok"], true, "{answer}");
    assert_eq!(answer["value"]["native_manifest_apply"], true);
    assert_eq!(answer["value"]["manifest"], request["change"]["after"]);
    assert!(!manifest.exists());
    assert_eq!(
        dispatch(&request).unwrap()["error"]["transition"],
        "authority_repair_publication_claimed"
    );
    request["op"] = json!("publication_repair_apply");
    request["owner_pid"] = json!(8);
    assert_eq!(
        dispatch(&request).unwrap()["error"]["transition"],
        "authority_repair_authorization_invalid"
    );
    assert!(!manifest.exists());
    request["owner_pid"] = json!(7);
    request["budget"] = json!({"inverse_ms": 0});
    assert_eq!(
        dispatch(&request).unwrap()["error"]["transition"],
        "deadline_exceeded"
    );
    assert!(!manifest.exists());
    request.as_object_mut().unwrap().remove("budget");
    let answer = dispatch(&request).unwrap();
    assert_eq!(answer["ok"], true, "{answer}");
    let expected = STANDARD
        .decode(request["change"]["after"].as_str().unwrap())
        .unwrap();
    assert_eq!(std::fs::read(&manifest).unwrap(), expected);
    assert_eq!(answer["events"].as_array().unwrap().len(), 1);

    // Even if another process deletes the manifest again, the grant cannot
    // issue a second write against the same prepared inverse.
    std::fs::remove_file(&manifest).unwrap();
    assert_eq!(
        dispatch(&request).unwrap()["error"]["transition"],
        "authority_repair_publication_claimed"
    );
    assert!(!manifest.exists());
}
