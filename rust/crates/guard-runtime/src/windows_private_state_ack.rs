//! Retire the Windows direct-lane ACK of a stopped publisher.

use crate::policy_store::policy_store_direct_lane::{
    windows_ack_owner, DIRECT_LANE_ACK_FILE_NAME, DIRECT_LANE_ACK_MAX_BYTES, DIRECT_LANE_ACK_SCHEMA,
};

#[cfg(windows)]
use crate::policy_store::policy_store_direct_lane::DIRECT_LANE_ACK_DIRECTORY;

use super::PrivateStore;
#[cfg(windows)]
use super::SystemStore;

#[derive(Clone, Debug, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct LegacyAckTarget {
    generation: u64,
    policy_digest: String,
}

impl LegacyAckTarget {
    pub(super) fn valid(&self) -> bool {
        self.policy_digest.len() == 64
            && self
                .policy_digest
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit())
    }
}

pub(super) fn retire_legacy_direct_lane_ack(
    store: &impl PrivateStore,
    directory: &str,
    private_root: &str,
    target: &LegacyAckTarget,
) -> Result<bool, String> {
    let Some(body) = store.read(
        directory,
        DIRECT_LANE_ACK_FILE_NAME,
        DIRECT_LANE_ACK_MAX_BYTES,
        None,
    )?
    else {
        return Ok(false);
    };
    let Ok(ack) = serde_json::from_slice::<serde_json::Value>(&body) else {
        return Ok(false);
    };
    if ack["schema"].as_str() != Some(DIRECT_LANE_ACK_SCHEMA)
        || ack["generation"].as_u64() != Some(target.generation)
        || ack["policy_digest"].as_str() != Some(&target.policy_digest)
        || !ack["evidence_consumer"].is_null()
        || !ack["windows_publication"].is_null()
        || !ack["windows_owner"].is_null()
    {
        return Ok(false);
    }
    store.delete(
        directory,
        DIRECT_LANE_ACK_FILE_NAME,
        private_root,
        Some(&body),
    )
}

#[cfg(windows)]
pub(crate) const PREPARE_ACK_FEATURE: &str = "native-windows-prepare-direct-lane-ack-v1";

#[cfg(windows)]
pub(crate) fn prepare_direct_lane_ack(bytes: &[u8]) -> Result<serde_json::Value, String> {
    use crate::policy_store::policy_snapshot_materialize::now_ms;
    use base64::Engine;
    use serde_json::{json, Value};
    use std::path::{Component, PathBuf};

    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Request {
        guard_home: PathBuf,
        generation: u64,
        policy_digest: String,
        evidence_consumer: Option<String>,
        renew: bool,
        compare_delete: bool,
        owner_required: bool,
        publisher_pid: u32,
    }

    const INVALID: &str = "windows_direct_lane_ack_request_invalid";
    const UNAVAILABLE: &str = "windows_direct_lane_ack_prepare_unavailable";
    let request: Request = serde_json::from_slice(bytes).map_err(|_| INVALID)?;
    if !request.guard_home.is_absolute()
        || request
            .guard_home
            .components()
            .any(|part| part == Component::ParentDir)
        || request.policy_digest.len() != 64
        || !request
            .policy_digest
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit())
        || request.evidence_consumer.as_deref().is_some_and(|value| {
            !guard_policy_snapshot::WorkspaceReadinessLease::valid_publication(value)
        })
    {
        return Err(INVALID.into());
    }

    if request.renew {
        let directory = request
            .guard_home
            .join("native-runtime")
            .join(DIRECT_LANE_ACK_DIRECTORY);
        let directory = directory.to_str().ok_or(INVALID)?;
        let current = SystemStore.read(
            directory,
            DIRECT_LANE_ACK_FILE_NAME,
            DIRECT_LANE_ACK_MAX_BYTES,
            None,
        )?;
        let current: Option<Value> = current.and_then(|bytes| serde_json::from_slice(&bytes).ok());
        if let Some((ack, written)) = current
            .as_ref()
            .and_then(|ack| Some((ack, ack["generation"].as_u64()?)))
        {
            let consumer = request.evidence_consumer.as_deref();
            let other_consumer = ack["evidence_consumer"].as_str();
            let consumer_bound = consumer.is_some() || !ack["evidence_consumer"].is_null();
            if written > request.generation
                || (written == request.generation
                    && consumer_bound
                    && (consumer != other_consumer
                        || ack["policy_digest"].as_str() != Some(&request.policy_digest)))
            {
                return Ok(json!({"outcome": "superseded"}));
            }
        }
    }

    let expiry = now_ms()?.saturating_add(45_000);
    let mut ack = json!({
        "schema": DIRECT_LANE_ACK_SCHEMA,
        "generation": request.generation,
        "policy_digest": request.policy_digest,
        "lease_expires_at_ms": expiry,
    });
    if let Some(consumer) = request.evidence_consumer {
        ack["evidence_consumer"] = json!(consumer);
    }
    if request.compare_delete {
        let mut nonce = [0; 16];
        getrandom::fill(&mut nonce).map_err(|_| UNAVAILABLE)?;
        ack["windows_publication"] = json!(hex::encode(nonce));
        if request.owner_required {
            let owner_marker = crate::codex_hook_identity::process_start_token_within(
                request.publisher_pid,
                std::time::Duration::from_millis(500),
            )
            .ok_or(UNAVAILABLE)?;
            ack["windows_owner"] =
                json!({"pid": request.publisher_pid, "startToken": owner_marker});
        }
    }
    let body = serde_json::to_vec(&ack).map_err(|_| UNAVAILABLE)?;
    if body.len() as u64 > DIRECT_LANE_ACK_MAX_BYTES {
        return Err(INVALID.into());
    }
    // The caller records these exact bytes before handing them to the selected
    // resident. This helper only reads, so a lost reply cannot leave a mutation.
    Ok(json!({
        "outcome": "prepared",
        "content_b64": base64::engine::general_purpose::STANDARD.encode(body),
        "lease_expires_at_ms": expiry,
    }))
}

#[cfg(all(windows, test))]
#[test]
fn preparation_checks_renewal_and_builds_an_exact_publisher_receipt() {
    use base64::Engine;
    use serde_json::{json, Value};

    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().canonicalize().unwrap();
    let directory = home.join("native-runtime").join(DIRECT_LANE_ACK_DIRECTORY);
    let wire = |generation| {
        serde_json::to_vec(&json!({
            "guard_home": home,
            "generation": generation,
            "policy_digest": "a".repeat(64),
            "evidence_consumer": null,
            "renew": true,
            "compare_delete": true,
            "owner_required": true,
            "publisher_pid": std::process::id(),
        }))
        .unwrap()
    };
    SystemStore
        .write(
            directory.to_str().unwrap(),
            DIRECT_LANE_ACK_FILE_NAME,
            br#"{"generation":2}"#,
            home.to_str().unwrap(),
        )
        .unwrap();
    assert_eq!(
        prepare_direct_lane_ack(&wire(1)).unwrap(),
        json!({"outcome": "superseded"})
    );
    let first = prepare_direct_lane_ack(&wire(2)).unwrap();
    let second = prepare_direct_lane_ack(&wire(2)).unwrap();
    assert_eq!(first["outcome"], "prepared");
    let decode = |reply: Value| {
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(reply["content_b64"].as_str().unwrap())
            .unwrap();
        let ack: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(windows_ack_owner(&bytes).unwrap().0, std::process::id());
        assert_eq!(ack["lease_expires_at_ms"], reply["lease_expires_at_ms"]);
        ack
    };
    let first = decode(first);
    let second = decode(second);
    assert_ne!(first["windows_publication"], second["windows_publication"]);
    assert_eq!(
        std::fs::read(directory.join(DIRECT_LANE_ACK_FILE_NAME)).unwrap(),
        br#"{"generation":2}"#
    );
}

pub(super) fn prune_direct_lane_ack(
    store: &impl PrivateStore,
    directory: &str,
    private_root: &str,
    owner_is_gone: impl FnOnce(u32, &str) -> bool,
) -> Result<bool, String> {
    let Some(bytes) = store.read(
        directory,
        DIRECT_LANE_ACK_FILE_NAME,
        DIRECT_LANE_ACK_MAX_BYTES,
        None,
    )?
    else {
        return Ok(false);
    };
    let Some((pid, token)) = windows_ack_owner(&bytes) else {
        return Ok(false);
    };
    if !owner_is_gone(pid, &token) {
        return Ok(false);
    }
    // The retiring owner may renew its ACK while the stop waits for exit.
    // Re-read after exit and compare-delete only that owner's current bytes.
    let Some(bytes) = store.read(
        directory,
        DIRECT_LANE_ACK_FILE_NAME,
        DIRECT_LANE_ACK_MAX_BYTES,
        None,
    )?
    else {
        return Ok(false);
    };
    if windows_ack_owner(&bytes) != Some((pid, token)) {
        return Ok(false);
    }
    store.delete(
        directory,
        DIRECT_LANE_ACK_FILE_NAME,
        private_root,
        Some(&bytes),
    )
}

#[cfg(windows)]
pub(crate) fn windows_owner_is_gone(pid: u32, token: &str) -> bool {
    token
        .strip_prefix("windows:")
        .and_then(|creation_time| creation_time.parse::<u64>().ok())
        .is_some_and(|creation_time| {
            guard_runtime_windows_process::process_is_gone_or_replaced(pid, creation_time)
                .unwrap_or(false)
        })
}

#[cfg(windows)]
pub(super) fn wait_for_windows_owner_exit(pid: u32, token: &str) -> bool {
    wait_for_windows_owner_exit_within(pid, token, std::time::Duration::from_secs(8))
}

#[cfg(windows)]
fn wait_for_windows_owner_exit_within(pid: u32, token: &str, wait: std::time::Duration) -> bool {
    token
        .strip_prefix("windows:")
        .and_then(|creation_time| creation_time.parse::<u64>().ok())
        .is_some_and(|creation_time| {
            guard_runtime_windows_process::wait_for_process_exit_or_replacement(
                pid,
                creation_time,
                wait,
            )
            .unwrap_or(false)
        })
}

#[cfg(windows)]
pub(crate) fn prune_stopped_ack_for_home(home: &std::path::Path, time_left: std::time::Duration) {
    let directory = home.join("native-runtime").join(DIRECT_LANE_ACK_DIRECTORY);
    let (Some(directory), Some(home)) = (directory.to_str(), home.to_str()) else {
        return;
    };
    let wait = time_left.min(std::time::Duration::from_secs(8));
    let _ = prune_direct_lane_ack(&SystemStore, directory, home, |pid, token| {
        wait_for_windows_owner_exit_within(pid, token, wait)
    });
}

#[cfg(not(windows))]
pub(crate) fn windows_owner_is_gone(_pid: u32, _token: &str) -> bool {
    false
}

#[cfg(not(windows))]
pub(super) fn wait_for_windows_owner_exit(_pid: u32, _token: &str) -> bool {
    false
}
