//! Decode the original Codex input and bind it to the stored approval.

use std::fmt;

use guard_command::hook_adapter_value::{OMap, OValue};
use guard_contracts::{ActionEnvelopeQueryV1, CodexLiveAllowPrecheckQueryV1, HookAdapterHostV1};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use super::{codex_live_precheck_for, evaluate_response, ordered_map, Failure};
use crate::pyjson::{float_repr, parse_mapping_lone_surrogates, JsonFailure, PyVal};

/// Leave room in the resident response for the envelope around the payload.
const MAX_INPUT_DEPTH: usize = 96;
/// Match the existing adapter's 4,096-item wire limit. An ordered object
/// carries a tag followed by a key and value for each entry.
const MAX_ORDERED_FIELDS: usize = (4_096 - 1) / 2;
pub(super) const INPUT_UNREPRESENTABLE: &str = "native_hook_adapter_raw_input_unrepresentable";

pub(crate) const FEATURE: &str = "hook-adapter-codex-live-input-v1";
pub(crate) const PROJECTION_FEATURE: &str = "hook-adapter-codex-live-projection-v1";
pub(crate) const MAX_STORE_INPUT_BYTES: usize = 1024 * 1024;

#[derive(Deserialize)]
#[serde(untagged)]
enum StoreInput {
    Raw(RawStoreInput),
    Legacy(LegacyStoreInput),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawStoreInput {
    hook_input: String,
    home_dir: Option<String>,
    path_env: Option<String>,
    host: HookAdapterHostV1,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LegacyStoreInput {
    adapter: ActionEnvelopeQueryV1,
    hook_input: String,
}

/// Resolve the original action using facts from the same store observation.
/// A payload this combined reply cannot carry can still try the older adapter.
pub(crate) fn store_projection(input: &Value, prepared: &Value) -> Option<Value> {
    let raw = input.get("hook_input")?.as_str()?;
    if raw.len() > MAX_STORE_INPUT_BYTES {
        return None;
    }
    let (mut adapter, hook_input) = match serde_json::from_value(input.clone()).ok()? {
        StoreInput::Raw(input) => (
            ActionEnvelopeQueryV1 {
                harness: "codex".to_owned(),
                event_name: "PreToolUse".to_owned(),
                payload: OValue::Map(OMap::new()).to_wire(),
                workspace: None,
                home_dir: input.home_dir,
                devin_project_dir: None,
                path_env: input.path_env,
                host: input.host,
            },
            input.hook_input,
        ),
        StoreInput::Legacy(input) => (input.adapter, input.hook_input),
    };
    let facts = serde_json::from_value(prepared.get("facts")?.clone()).ok()?;
    // Only the persisted approval may choose the workspace for this review.
    adapter.workspace = prepared.get("workspace")?.as_str().map(str::to_owned);
    precheck(&adapter, &facts, &hook_input).ok()
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Request {
    schema: String,
    request_id: String,
    query: Query,
}

impl fmt::Debug for Request {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("Request").finish_non_exhaustive()
    }
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Query {
    CodexLiveProjection {
        adapter: Option<ActionEnvelopeQueryV1>,
        hook_input: Vec<String>,
    },
    CodexLivePrecheck {
        adapter: ActionEnvelopeQueryV1,
        facts: Box<CodexLiveAllowPrecheckQueryV1>,
        hook_input: String,
    },
}

/// Project the original input in the pinned client even when the store owner
/// predates this operation. Policy review and settlement still use the owner.
pub(crate) fn client_projection(payload: &[u8]) -> Option<Result<Vec<u8>, String>> {
    use crate::resident_protocol::ResidentOperationV1;

    if !std::str::from_utf8(payload)
        .ok()?
        .contains("\"codex_live_input\"")
    {
        return None;
    }
    let envelope = crate::strict_json_value(payload).ok()?;
    if envelope["operation"] != "codex_live_input" {
        return None;
    }
    let ResidentOperationV1::CodexLiveInput(request) =
        crate::strict_json::from_value(envelope).ok()?
    else {
        return None;
    };
    Some(evaluate(&request))
}

pub(crate) fn evaluate(request: &Request) -> Result<Vec<u8>, String> {
    evaluate_response(
        request,
        &request.schema,
        &request.request_id,
        || match &request.query {
            Query::CodexLivePrecheck {
                adapter,
                facts,
                hook_input,
            } => precheck(adapter, facts, hook_input),
            Query::CodexLiveProjection {
                adapter,
                hook_input,
            } => project(adapter.as_ref(), &hook_input.concat()),
        },
    )
}

fn precheck(
    adapter: &ActionEnvelopeQueryV1,
    facts: &CodexLiveAllowPrecheckQueryV1,
    input: &str,
) -> Result<Value, Failure> {
    if !ordered_map(&adapter.payload)?.is_empty() {
        return Err(Failure::code("native_hook_adapter_payload_invalid"));
    }
    let Some(payload) = decode(input)? else {
        return Ok(json!({"hook_payload": null}));
    };
    let precheck = codex_live_precheck_for(adapter, facts, &payload)?;
    let hook_payload = if precheck["review_required"] == true {
        OValue::Map(payload).to_wire()
    } else {
        Value::Null
    };
    Ok(json!({"precheck": precheck, "hook_payload": hook_payload}))
}

/// Read the worker's event from the exact ordered payload the store approved.
/// Another event field can take precedence over the precheck's hook_event_name.
pub(crate) fn worker_event(wire: &Value) -> Option<String> {
    let payload = ordered_map(wire).ok()?;
    Some(crate::hook_payload_facts_op::event_from_fields(|key| {
        payload.get(key).and_then(OValue::as_str)
    }))
}

pub(crate) fn review_payload(input: &str) -> Option<Value> {
    Some(OValue::Map(decode(input).ok()??).to_wire())
}

fn decode(input: &str) -> Result<Option<OMap>, Failure> {
    let parsed = match parse_mapping_lone_surrogates(input) {
        Ok(parsed) if !parsed.mapped => parsed.value,
        Err(JsonFailure::Syntax) => return Ok(None),
        _ => return Err(Failure::code(INPUT_UNREPRESENTABLE)),
    };
    if !matches!(parsed, PyVal::Dict(_)) {
        return Ok(None);
    }
    match ordered(parsed, MAX_INPUT_DEPTH) {
        Some(OValue::Map(payload)) => Ok(Some(payload)),
        _ => Err(Failure::code(INPUT_UNREPRESENTABLE)),
    }
}

/// Signed edge reviews need only the decoded input. When the approval row
/// cannot travel with the input, also derive the facts for native composition.
fn project(adapter: Option<&ActionEnvelopeQueryV1>, input: &str) -> Result<Value, Failure> {
    let Some(payload) = decode(input)? else {
        return Ok(json!({"hook_payload": null}));
    };
    if let Some(adapter) = adapter {
        if !ordered_map(&adapter.payload)?.is_empty() {
            return Err(Failure::code("native_hook_adapter_payload_invalid"));
        }
        let (event, envelope) = super::codex_live_facts(adapter, &payload)?;
        // Never echo a large command twice in one bounded response.
        return Ok(json!({"hook_event_name": event, "fresh_envelope": envelope}));
    }
    Ok(json!({"hook_payload": OValue::Map(payload).to_wire()}))
}

fn ordered(value: PyVal, depth: usize) -> Option<OValue> {
    let child_depth = depth.checked_sub(1)?;
    Some(match value {
        PyVal::Null => OValue::Null,
        PyVal::Bool(value) => OValue::Bool(value),
        PyVal::Int(value) => OValue::Int(value),
        PyVal::Float(value) if value.is_finite() => OValue::Float(float_repr(value)),
        PyVal::Str(value) => OValue::Str(value),
        PyVal::List(items) => OValue::List(
            items
                .into_iter()
                .map(|item| ordered(item, child_depth))
                .collect::<Option<_>>()?,
        ),
        PyVal::Dict(entries) if entries.len() <= MAX_ORDERED_FIELDS => {
            let mut map = OMap::new();
            for (key, item) in entries {
                map.insert(&key, ordered(item, child_depth)?);
            }
            OValue::Map(map)
        }
        PyVal::Float(_) | PyVal::Dict(_) => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codex_live_input_bounds_ordered_fields_before_inserting_them() {
        let fields = |count: usize| {
            PyVal::Dict(
                (0..count)
                    .map(|key| (key.to_string(), PyVal::Null))
                    .collect(),
            )
        };
        assert!(ordered(fields(MAX_ORDERED_FIELDS), MAX_INPUT_DEPTH).is_some());
        let nested = PyVal::List(vec![fields(MAX_ORDERED_FIELDS + 1)]);
        assert!(ordered(nested, MAX_INPUT_DEPTH).is_none());
    }
}
