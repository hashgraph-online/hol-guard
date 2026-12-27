//! Resident-owned launch facts for queued connector setup reviews.

use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

use crate::hook_payload_facts_op::{command, tool_input};
use crate::resident_protocol::encode_response;

pub(crate) const HOOK_CONNECTOR_FACTS_FEATURE: &str = "hook-connector-facts-v1";
const REQUEST_SCHEMA: &str = "guard-hook-connector-facts-request.v1";
pub(crate) const RESULT_SCHEMA: &str = "guard-hook-connector-facts-result.v1";
const MAX_LOOKUP_BYTES: usize = 256 * 1024;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct HookConnectorFactsRequestV1 {
    pub(crate) schema: String,
    pub(crate) request_id: String,
    pub(crate) payload: Value,
    pub(crate) reason_code: String,
    pub(crate) workspace: Option<String>,
    pub(crate) home_dir: Option<String>,
    pub(crate) user_home: String,
    pub(crate) env: BTreeMap<String, String>,
}

/// A launch an older daemon resolved up front or that a queue call resolves
/// inside its advisory budget. Neither the environment nor its stamp is stored.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct LookupAsk {
    command: String,
    cwd: String,
    home_dir: Option<String>,
    user_home: String,
    env: BTreeMap<String, String>,
    #[serde(skip)]
    resolve_cwd: bool,
}

fn launch_cwd(payload: &Map<String, Value>, workspace: Option<&str>) -> Option<String> {
    let payload_cwd = payload
        .get("cwd")
        .and_then(Value::as_str)
        .filter(|value| !crate::claude_hook_bridge_render::py_strip(value).is_empty());
    let candidate = payload_cwd.or_else(|| {
        workspace.filter(|value| !crate::claude_hook_bridge_render::py_strip(value).is_empty())
    })?;
    Path::new(candidate)
        .is_absolute()
        .then(|| candidate.to_owned())
}

fn stamped_path(payload: &Map<String, Value>) -> Option<String> {
    payload
        .get("guard_execution_environment")
        .and_then(Value::as_object)
        .and_then(|environment| environment.get("path"))
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty() && !value.contains('\0'))
        .map(ToOwned::to_owned)
}

pub(crate) fn evaluate(request: &HookConnectorFactsRequestV1) -> Result<Vec<u8>, String> {
    if request.schema != REQUEST_SCHEMA
        || request.request_id.is_empty()
        || request.request_id.len() > 128
        || request.user_home.is_empty()
        || request.user_home.contains('\0')
        || request
            .env
            .iter()
            .any(|(key, value)| key.contains('\0') || value.contains('\0'))
    {
        return Err("hook_connector_facts_payload_invalid".to_owned());
    }
    let payload = request
        .payload
        .as_object()
        .ok_or_else(|| "hook_connector_facts_payload_invalid".to_owned())?;
    let connector_lookup = if crate::connector_setup::is_non_recognition(Some(&request.reason_code))
    {
        LookupAsk::from_payload(
            payload,
            request.workspace.as_deref(),
            request.home_dir.as_deref(),
            &request.user_home,
            request.env.clone(),
        )
        .and_then(LookupAsk::resolve)
    } else {
        None
    };
    encode_response(&json!({
        "schema": RESULT_SCHEMA,
        "result": {
            "request_id": request.request_id,
            "connector_lookup": connector_lookup,
        },
    }))
}

impl LookupAsk {
    pub(crate) fn from_payload(
        payload: &Map<String, Value>,
        workspace: Option<&str>,
        home_dir: Option<&str>,
        user_home: &str,
        mut env: BTreeMap<String, String>,
    ) -> Option<Self> {
        let command = command(payload, tool_input(payload).as_ref())?;
        let cwd = launch_cwd(payload, workspace)?;
        if user_home.is_empty()
            || user_home.contains('\0')
            || env
                .iter()
                .any(|(key, value)| key.contains('\0') || value.contains('\0'))
        {
            return None;
        }
        if let Some(path) = stamped_path(payload) {
            env.insert("PATH".to_owned(), path);
        }
        Some(Self {
            command,
            cwd,
            home_dir: home_dir.map(str::to_owned),
            user_home: user_home.to_owned(),
            env,
            resolve_cwd: true,
        })
    }

    fn resolve(mut self) -> Option<Self> {
        if self.resolve_cwd {
            let resolved = Path::new(&self.cwd).canonicalize().ok()?;
            if !resolved.is_dir() {
                return None;
            }
            self.cwd = resolved.to_string_lossy().into_owned();
        }
        (serde_json::to_vec(&self).ok()?.len() <= MAX_LOOKUP_BYTES).then_some(self)
    }
}

#[path = "hook_connector_facts_queue.rs"]
mod queue;

#[cfg(test)]
#[path = "hook_connector_facts_op_tests.rs"]
mod tests;
