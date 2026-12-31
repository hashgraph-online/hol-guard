//! `HookAdapter` — resident per-harness hook payload adapter.
//!
//! Python forwards the raw harness hook payload and the host facts Rust may not
//! read (home, cwd, `PATH`); this op owns payload preparation, the typed action
//! envelope (transparent-shell normalization, redaction, target paths, network
//! hosts, package intent, action identity), and the command text views. Package
//! intent runs in-process on the resident's own parser, so the envelope costs
//! one round trip. Every failure is typed and fail closed.

use std::collections::{BTreeMap, HashSet};
use std::path::Path;

use guard_command::hook_adapter_envelope::{
    apply_patch_paths, command_detail_text, command_text, normalize_harness_envelope,
    workspace_label, EnvelopeRequest, IntentSummary,
};
use guard_command::hook_adapter_paths::PathEnv;
use guard_command::hook_adapter_prepare::{prepare_payload, AdapterError};
use guard_command::hook_adapter_value::{OMap, OValue};
use guard_command::package_intent_parser::parse_package_intent;
use guard_contracts::{
    ActionEnvelopeQueryV1, CodexLiveAllowPrecheckQueryV1, CodexLivePrecheckAdapterQueryV1,
    HookAdapterHostV1, HookAdapterQueryV1, HookAdapterRequestV1, HookAdapterResultV1,
    HOOK_ADAPTER_REQUEST_SCHEMA, HOOK_ADAPTER_RESULT_SCHEMA,
};
use serde::Serialize;
use serde_json::{json, Value};

const RESPONSE_TOO_LARGE: &str = "native_hook_adapter_response_too_large";

/// The sender must fit the wire cap before the resident can inspect a query.
/// Drop optional environment facts before substituting output blobs. Never
/// retry a reduced payload with a different connector environment.
pub(crate) fn transport() -> Value {
    use guard_command::hook_adapter_envelope::{OUTPUT_BLOBS, REDACTION};
    let substitutions: serde_json::Map<String, Value> = OUTPUT_BLOBS
        .iter()
        .map(|key| ((*key).into(), json!(REDACTION)))
        .collect();
    let ordinary = json!([false, false]);
    let compact = json!([true, false]);
    let attempts = json!([ordinary, compact]);
    json!({
        "live": {
            "input": codex_live_input::FEATURE,
            "projection": codex_live_input::PROJECTION_FEATURE,
            "legacy_rows": crate::hook_artifact_compose_codex_live_allow::legacy_row_layout(),
            "split_on": ["native_hook_adapter_request_too_large", codex_live_input::INPUT_UNREPRESENTABLE, RESPONSE_TOO_LARGE],
            "reserve": 64 * 1024,
        },
        "result": HOOK_ADAPTER_RESULT_SCHEMA,
        "feature": guard_contracts::HOOK_ADAPTER_FEATURE,
        "envelope_fields": guard_command::hook_adapter_envelope::envelope_fields(),
        "wire": guard_command::hook_adapter_value::wire_contract(),
        "limit": 4 * 1024 * 1024,
        "overhead": 256,
        "adapter": {"frame": {"schema": HOOK_ADAPTER_REQUEST_SCHEMA, "request_id": ""}, "reserve": 0, "attempts": attempts},
        "review": {"frame": {}, "reserve": 64 * 1024, "attempts": attempts},
        "connector": {"frame": {}, "reserve": 64 * 1024, "attempts": [[false, true], ordinary, compact]},
        "substitutions": substitutions,
        "review_event": "PreToolUse",
    })
}

/// A typed failure: `code` plus an optional detail the Python side maps back
/// to the exception the old in-process path raised.
pub(crate) struct Failure {
    code: String,
    payload: Option<Value>,
}

impl Failure {
    fn code(code: &str) -> Self {
        Self {
            code: code.to_owned(),
            payload: None,
        }
    }
}

impl From<AdapterError> for Failure {
    fn from(error: AdapterError) -> Self {
        match error {
            AdapterError::ClinePayload(message) => Self {
                code: "native_hook_adapter_cline_payload".to_owned(),
                payload: Some(json!({ "message": message })),
            },
            AdapterError::UnsupportedHarness(harness) => Self {
                code: "native_hook_adapter_unsupported_harness".to_owned(),
                payload: Some(json!({ "harness": harness })),
            },
            AdapterError::Unsupported(code) => Self::code(code),
        }
    }
}

pub(crate) fn evaluate_hook_adapter_request(
    request: &HookAdapterRequestV1,
) -> Result<Vec<u8>, String> {
    evaluate_response(request, &request.schema, &request.request_id, || {
        answer(&request.query)
    })
}

fn evaluate_response(
    request: &impl Serialize,
    schema: &str,
    request_id: &str,
    operation: impl FnOnce() -> Result<Value, Failure>,
) -> Result<Vec<u8>, String> {
    let request_sha256 = request_digest(request)?;
    if schema != HOOK_ADAPTER_REQUEST_SCHEMA {
        return Err("native_hook_adapter_schema_mismatch".to_owned());
    }
    let (status, code, payload) = match operation() {
        Ok(payload) => ("ok", "ok".to_owned(), Some(payload)),
        Err(failure) => ("error", failure.code, failure.payload),
    };
    let result = |status: &str, code: String, payload: Option<Value>| HookAdapterResultV1 {
        schema: HOOK_ADAPTER_RESULT_SCHEMA.to_owned(),
        request_id: request_id.to_owned(),
        request_sha256: request_sha256.clone(),
        status: status.to_owned(),
        code,
        payload,
    };
    match crate::resident_protocol::encode_response(&result(status, code, payload)) {
        Ok(bytes) => Ok(bytes),
        Err(_) => crate::resident_protocol::encode_response(&result(
            "error",
            RESPONSE_TOO_LARGE.to_owned(),
            None,
        )),
    }
}

fn request_digest(request: &impl Serialize) -> Result<String, String> {
    let invalid = || "native_hook_adapter_request_invalid".to_owned();
    let material = serde_json::to_value(request).map_err(|_| invalid())?;
    let mut bytes = Vec::new();
    crate::context_digest_json::write_canonical_json_with_limit(&material, &mut bytes, usize::MAX)
        .map_err(|_| invalid())?;
    Ok(format!(
        "sha256:{}",
        guard_policy_snapshot::digest_bytes(&bytes)
    ))
}

fn ordered(value: &Value) -> Result<OValue, Failure> {
    OValue::from_wire(value).map_err(Failure::code)
}

fn ordered_map(value: &Value) -> Result<OMap, Failure> {
    match ordered(value)? {
        OValue::Map(map) => Ok(map),
        _ => Err(Failure::code("native_hook_adapter_wire_invalid")),
    }
}

/// Digests of the oversize strings in `payload`; only byte-exact echoes of
/// these may be returned as references.
fn ref_digests(payload: &OMap) -> HashSet<String> {
    let mut digests = HashSet::new();
    for (_, value) in payload.iter() {
        value.collect_ref_digests(&mut digests);
    }
    digests
}

fn path_env(host: &HookAdapterHostV1) -> PathEnv {
    PathEnv {
        tilde_home: host.tilde_home.clone(),
        default_home: host.default_home.clone(),
        cwd: host.cwd.clone(),
    }
}

fn answer(query: &HookAdapterQueryV1) -> Result<Value, Failure> {
    match query {
        HookAdapterQueryV1::PreparePayload {
            harness,
            payload,
            devin_project_dir,
        } => {
            let input = ordered_map(payload)?;
            let known = ref_digests(&input);
            let prepared = prepare_payload(harness, &input, devin_project_dir.as_deref())?;
            Ok(OValue::Map(prepared).to_wire_with_refs(&known))
        }
        HookAdapterQueryV1::ActionEnvelope(query) => action_envelope(query),
        HookAdapterQueryV1::CodexLivePrecheck(query) => codex_live_precheck(query),
        HookAdapterQueryV1::CommandDetail {
            text,
            home_dir,
            host,
        } => {
            let detail = command_detail_text(text, home_dir.as_deref(), &path_env(host))?;
            Ok(json!({ "text": detail }))
        }
        HookAdapterQueryV1::CommandText {
            tool_name,
            tool_input,
        } => {
            let input = match ordered(tool_input)? {
                OValue::Map(map) => Some(map),
                _ => None,
            };
            let known = input.as_ref().map(ref_digests).unwrap_or_default();
            let text = input.and_then(|input| command_text(tool_name.as_str(), &input));
            let wire = text.map(|text| OValue::Str(text).to_wire_with_refs(&known));
            Ok(json!({ "text": wire }))
        }
        HookAdapterQueryV1::WorkspaceLabel {
            workspace,
            home_dir,
            host,
        } => {
            let label = workspace_label(workspace, home_dir.as_deref(), &path_env(host))?;
            Ok(json!({ "text": label }))
        }
        HookAdapterQueryV1::ApplyPatchPaths { tool_input } => {
            let paths = match ordered(tool_input)? {
                OValue::Map(map) => apply_patch_paths(&map),
                _ => Vec::new(),
            };
            Ok(json!({ "paths": paths }))
        }
        HookAdapterQueryV1::ReviewRequest(query) => review_request::review_request(query),
    }
}

fn action_envelope(query: &ActionEnvelopeQueryV1) -> Result<Value, Failure> {
    let (envelope, payload) = envelope_map(query)?;
    Ok(OValue::Map(envelope).to_wire_with_refs(&ref_digests(&payload)))
}

fn codex_live_precheck(query: &CodexLivePrecheckAdapterQueryV1) -> Result<Value, Failure> {
    let payload = ordered_map(&query.adapter.payload)?;
    codex_live_precheck_for(&query.adapter, &query.facts, &payload)
}

fn codex_live_precheck_for(
    adapter: &ActionEnvelopeQueryV1,
    facts: &CodexLiveAllowPrecheckQueryV1,
    payload: &OMap,
) -> Result<Value, Failure> {
    let mut facts = facts.clone();
    (facts.hook_event_name, facts.fresh_envelope) = codex_live_facts(adapter, payload)?;
    Ok(crate::hook_artifact_compose_codex_live_allow::codex_live_allow_precheck(&facts))
}

fn codex_live_facts(
    adapter: &ActionEnvelopeQueryV1,
    payload: &OMap,
) -> Result<(Value, Value), Failure> {
    if adapter.harness != "codex" || adapter.event_name != "PreToolUse" {
        return Err(Failure::code("native_hook_adapter_payload_invalid"));
    }
    let envelope = envelope_for(adapter, payload)?;
    let event = json!(payload.get("hook_event_name").and_then(OValue::as_str));
    let fresh = serde_json::from_str(&OValue::Map(envelope).compact_json())
        .map_err(|_| Failure::code("native_hook_adapter_payload_invalid"))?;
    Ok((event, fresh))
}

/// The typed action envelope for `query`, with the decoded payload it read.
fn envelope_map(query: &ActionEnvelopeQueryV1) -> Result<(OMap, OMap), Failure> {
    let payload = ordered_map(&query.payload)?;
    let envelope = envelope_for(query, &payload)?;
    Ok((envelope, payload))
}

fn envelope_for(query: &ActionEnvelopeQueryV1, payload: &OMap) -> Result<OMap, Failure> {
    let environment: Option<BTreeMap<String, String>> = query
        .path_env
        .as_ref()
        .map(|path| BTreeMap::from([("PATH".to_owned(), path.clone())]));
    let mut provider = |command: &str, workspace: Option<&Path>, home: Option<&Path>| {
        parse_package_intent(command, workspace, home, None, environment.as_ref()).map(|intent| {
            IntentSummary {
                package_manager: intent.package_manager,
                intent_kind: intent.intent_kind.to_owned(),
                targets: intent
                    .targets
                    .into_iter()
                    .map(|target| (target.raw_spec, target.package_name))
                    .collect(),
            }
        })
    };
    let request = EnvelopeRequest {
        harness: &query.harness,
        event_name: &query.event_name,
        payload,
        workspace: query.workspace.as_deref(),
        home_dir: query.home_dir.as_deref(),
        devin_project_dir: query.devin_project_dir.as_deref(),
        env: path_env(&query.host),
    };
    normalize_harness_envelope(&request, &mut provider).map_err(Failure::from)
}

#[path = "hook_adapter_client.rs"]
pub(crate) mod client;

#[path = "hook_adapter_codex_live_input.rs"]
pub(crate) mod codex_live_input;

#[path = "hook_adapter_review_request.rs"]
pub(crate) mod review_request;

#[cfg(test)]
#[path = "hook_adapter_op_tests.rs"]
mod tests;
