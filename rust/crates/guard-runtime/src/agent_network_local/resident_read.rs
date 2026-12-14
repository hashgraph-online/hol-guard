//! Correlated requests to the existing local Swarm resident.
use super::*;
use crate::package_authority_op::request_digest_with_limit;

#[derive(Serialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub(super) enum Lookup<'a> {
    EnrollmentTarget { agent_ref: &'a str },
    RunPresence { agent_ref: &'a str },
    LaunchReceipt { key: &'a guard_swarm::LaunchKey },
    SyncNetworkWork {},
}

pub(super) fn lookup(home: &Path, input: Lookup<'_>) -> Result<Option<Value>, (u16, Value)> {
    let unavailable = || (503, json!({"error":"network_run_lookup_unavailable"}));
    let home = home.canonicalize().map_err(|_| unavailable())?;
    let state_dir = home
        .join("native-runtime")
        .canonicalize()
        .map_err(|_| unavailable())?;
    let id = hex::encode(crate::encrypted_secret_store::random_bytes(16));
    let request = json!({"request_id":id, "schema":"guard-swarm-request.v1",
        "query":{"guard_home":home,"cli_path":"","input":input}});
    let digest = request_digest_with_limit(&request, 32768).map_err(|_| unavailable())?;
    let frame = serde_json::to_vec(&json!({"operation":"swarm","request":request}))
        .map_err(|_| unavailable())?;
    let bytes = crate::managed_resident::client_request(
        &state_dir,
        &frame,
        std::time::Duration::from_secs(5),
    )
    .map_err(|_| unavailable())?;
    let reply: Value = serde_json::from_slice(&bytes).map_err(|_| unavailable())?;
    if reply["schema"] != "guard-swarm-result.v1"
        || reply["request_id"] != id
        || reply["request_sha256"] != digest
    {
        return Err(unavailable());
    }
    if reply["status"] == "error" && reply["code"] == "swarm_unknown_run" {
        return Ok(None);
    }
    if reply["status"] != "ok" {
        return Err(unavailable());
    }
    Ok(Some(reply["payload"].clone()))
}
