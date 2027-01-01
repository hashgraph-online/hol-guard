//! Bound passive HTTP exchange receipts. It does not open a network connection.
use super::sha;
use super::{append_response, complete_http, inspect_reply, DiscoveryPages, Value};
use base64::Engine;
use serde::Deserialize;
use std::collections::BTreeSet;
const SCHEMA: &str = "guard.scanner-mcp-discovery-http.v1";
const CAP: usize = 256 * 1024;

#[derive(Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
enum Request {
    #[serde(rename = "http_exchange")]
    Exchange {
        schema: String,
        version: String,
        request_id: i64,
        method: String,
        body_base64: String,
        transcript_base64: String,
    },
    #[serde(rename = "http_prepare")]
    Prepare {
        schema: String,
        version: String,
        state: Value,
        transcript_base64: String,
        advertised: BTreeSet<String>,
    },
    #[serde(rename = "http_finish")]
    Finish {
        schema: String,
        version: String,
        state: Value,
        transcript_base64: String,
        advertised: BTreeSet<String>,
        evidence_sha256: String,
        analyzer: Option<String>,
    },
}
fn decode(text: &str) -> Option<Vec<u8>> {
    if text.len() > CAP.div_ceil(3) * 4 {
        return None;
    }
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(text)
        .ok()?;
    (bytes.len() <= CAP).then_some(bytes)
}
fn prepare(
    version: &str,
    state: Value,
    transcript: &str,
    advertised: &BTreeSet<String>,
) -> Option<(String, Value, Value)> {
    if !super::summary::VERSIONS.contains(&version)
        || state.get("protocol").and_then(Value::as_str) != Some(version)
    {
        return None;
    }
    let mut page = DiscoveryPages::restore_state(state.clone())?;
    let raw = decode(transcript)?;
    let mut tools = None;
    let fields = complete_http(&mut page, &raw, version, advertised, |selected| {
        // Capture the exact analyzer input instead of invoking an external
        // service or accepting a replacement tool list.
        tools = Some(super::contracts::callback_json(&Value::Array(
            selected.to_vec(),
        )));
        true
    })?;
    let fields = serde_json::to_value(fields).ok()?;
    let tools = serde_json::to_value(tools).ok()?;
    let material = serde_json::json!({"version":version,"state":state,"capture_sha256":sha(&raw),"advertised":advertised,"fields":fields,"tools_json":tools});
    Some((sha(&serde_json::to_vec(&material).ok()?), fields, tools))
}
pub(crate) fn http_answer(input: &[u8]) -> Option<Value> {
    if input.len() > super::MAX_REQUEST {
        return None;
    }
    let request: Request = serde_json::from_slice(input).ok()?;
    let body = match request {
        Request::Exchange {
            schema,
            version,
            request_id,
            method,
            body_base64,
            transcript_base64,
        } => {
            if schema != SCHEMA
                || !super::summary::VERSIONS.contains(&version.as_str())
                || !matches!(
                    method.as_str(),
                    "initialize"
                        | "server/discover"
                        | "notifications/initialized"
                        | "tools/list"
                        | "prompts/list"
                        | "resources/list"
                        | "tasks/list"
                        | "skills/list"
                )
            {
                return None;
            }
            let mut transcript = decode(&transcript_base64)?;
            let body = decode(&body_base64)?;
            let fields = inspect_reply(&version, request_id, &method, &body)?;
            if method != "notifications/initialized" {
                append_response(&mut transcript, &body)?;
            }
            serde_json::json!({"operation":"http_exchange","advertised":fields,"transcript_base64":base64::engine::general_purpose::STANDARD.encode(&transcript)})
        }
        Request::Prepare {
            schema,
            version,
            state,
            transcript_base64,
            advertised,
        } => {
            if schema != SCHEMA {
                return None;
            }
            let (digest, _, tools) = prepare(&version, state, &transcript_base64, &advertised)?;
            serde_json::json!({"operation":"http_prepare","evidence_sha256":digest,"tools_json":tools})
        }
        Request::Finish {
            schema,
            version,
            state,
            transcript_base64,
            advertised,
            evidence_sha256,
            analyzer,
        } => {
            if schema != SCHEMA {
                return None;
            }
            let (digest, fields, tools) =
                prepare(&version, state, &transcript_base64, &advertised)?;
            if evidence_sha256 != digest
                || (!tools.is_null() && analyzer.as_deref() != Some("valid"))
                || (tools.is_null() && analyzer.is_some())
            {
                return None;
            }
            serde_json::json!({"operation":"http_finish","evidence_sha256":digest,"fields":fields})
        }
    };
    Some(serde_json::json!({"schema":SCHEMA,"request_sha256":sha(input),"body":body}))
}
