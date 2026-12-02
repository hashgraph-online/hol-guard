//! Resident-only native secret execution.
//!
//! The request carries the exact broker payload that was presented for
//! approval. The resident compares that payload before consuming the approval
//! artifact, then resolves and delivers the value without returning it.
//! The resident advertises this capability once its approval contract is
//! available. The public CLI remains separately gated until its orchestration
//! path can issue the same approval artifact and preserve the Always allow
//! invariant.

use guard_contracts::ApprovalConsumeRequestV3;
use guard_policy_snapshot::canonical_json_bytes;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::secret_delivery::{self, ApprovedExecutionBinding, Sink};

const MAX_PROGRAM_BYTES: usize = 4096;
const MAX_ARGS: usize = 128;
const MAX_ARGUMENT_BYTES: usize = 4096;
const REVIEWED_TOOL_NAME: &str = "hol-guard.secrets.exec";
pub(crate) const FEATURE: &str = "secret-exec-v1";

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Request {
    pub(crate) approval: ApprovalConsumeRequestV3,
    pub(crate) broker: crate::secret_broker::Request,
    pub(crate) program: String,
    #[serde(default)]
    pub(crate) args: Vec<String>,
}

fn validate_request(request: &Request) -> Result<(), String> {
    if request.program.is_empty()
        || request.program.len() > MAX_PROGRAM_BYTES
        || request.program.chars().any(char::is_control)
    {
        return Err("secret_program_invalid".to_owned());
    }
    if request.args.len() > MAX_ARGS
        || request.args.iter().any(|argument| {
            argument.len() > MAX_ARGUMENT_BYTES || argument.chars().any(char::is_control)
        })
    {
        return Err("secret_argument_invalid".to_owned());
    }
    if request
        .approval
        .envelope
        .raw_payload
        .get("tool_name")
        .and_then(Value::as_str)
        != Some(REVIEWED_TOOL_NAME)
    {
        return Err("secret_approval_action_invalid".to_owned());
    }
    let payload = request
        .approval
        .envelope
        .raw_payload
        .get("secret_execution")
        .ok_or_else(|| "secret_approval_payload_missing".to_owned())?;
    if request.broker.version.is_none()
        && payload
            .get("broker")
            .and_then(Value::as_object)
            .and_then(|broker| broker.get("version"))
            .is_some_and(Value::is_null)
    {
        return Err("secret_approval_payload_mismatch".to_owned());
    }
    approved_payload_matches(&request.broker, &request.program, &request.args, payload)
}

fn approved_payload_matches(
    broker: &crate::secret_broker::Request,
    program: &str,
    args: &[String],
    payload: &Value,
) -> Result<(), String> {
    let expected = canonical_json_bytes(&approved_payload_parts(broker, program, args))
        .map_err(|_| "secret_approval_payload_invalid".to_owned())?;
    let actual =
        canonical_json_bytes(payload).map_err(|_| "secret_approval_payload_invalid".to_owned())?;
    if actual == expected {
        Ok(())
    } else {
        Err("secret_approval_payload_mismatch".to_owned())
    }
}

fn sink(request: &crate::secret_broker::Request) -> Result<Sink, String> {
    match request.sink.as_str() {
        "environment" => Ok(Sink::Environment(request.destination.clone())),
        "stdin" => Ok(Sink::Stdin),
        _ => Err("secret_sink_unsupported".to_owned()),
    }
}

pub(crate) fn evaluate(
    request: Request,
    store: &crate::policy_store::PolicySnapshotStore,
) -> Result<Vec<u8>, String> {
    validate_request(&request)?;
    let sink = match sink(&request.broker)? {
        Sink::FileDescriptor => return Err("secret_sink_unsupported".to_owned()),
        other => other,
    };
    let (binding, secret) = {
        crate::approval::consume_approval(request.approval.clone(), store)?;
        crate::secret_broker::materialize(&request.broker)?
    };
    let binding_digest = binding.digest();
    let binding = ApprovedExecutionBinding::from_digest(binding_digest.clone())?;
    let result =
        secret_delivery::deliver(&secret, &request.program, &request.args, sink, &binding)?;
    crate::encode_response(&json!({
        "ok": true,
        "schema": "guard.secret-exec-result.v1",
        "status": result.status,
        "redacted": result.redacted,
        "binding_digest": binding_digest,
    }))
}

fn approved_payload_parts(
    broker: &crate::secret_broker::Request,
    program: &str,
    args: &[String],
) -> Value {
    let mut value = serde_json::to_value(broker).expect("typed broker serializes");
    if broker.version.is_none() {
        value
            .as_object_mut()
            .expect("typed broker is an object")
            .remove("version");
    }
    json!({"broker": value, "program": program, "args": args})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn absent_version_is_omitted_from_approved_payload() {
        let broker = crate::secret_broker::Request {
            schema: crate::secret_broker::SCHEMA.to_owned(),
            operation: "materialize".to_owned(),
            reference: "guard-secret://native/scope/name".to_owned(),
            capability: "secret.resolve".to_owned(),
            sink: "stdin".to_owned(),
            destination: String::new(),
            process_digest: "a".repeat(64),
            workspace_digest: "b".repeat(64),
            purpose: "fixture".to_owned(),
            policy_digest: "c".repeat(64),
            extension_digest: "d".repeat(64),
            version: None,
        };
        let payload = approved_payload_parts(&broker, "tool", &[]);
        assert!(payload["broker"].get("version").is_none());
        assert!(approved_payload_matches(&broker, "tool", &[], &payload).is_ok());
        let mut explicit_null = payload.clone();
        explicit_null["broker"]["version"] = Value::Null;
        assert!(approved_payload_matches(&broker, "tool", &[], &explicit_null).is_err());
    }

    #[test]
    fn payload_mismatch_is_rejected_before_approval_consumption() {
        let broker = crate::secret_broker::Request {
            schema: crate::secret_broker::SCHEMA.to_owned(),
            operation: "materialize".to_owned(),
            reference: "guard-secret://native/scope/name".to_owned(),
            capability: "secret.resolve".to_owned(),
            sink: "stdin".to_owned(),
            destination: String::new(),
            process_digest: "a".repeat(64),
            workspace_digest: "b".repeat(64),
            purpose: "fixture".to_owned(),
            policy_digest: "c".repeat(64),
            extension_digest: "d".repeat(64),
            version: None,
        };
        let mut payload = approved_payload_parts(&broker, "tool", &[]);
        payload["program"] = Value::String("other-tool".to_owned());
        assert_eq!(
            approved_payload_matches(&broker, "tool", &[], &payload).unwrap_err(),
            "secret_approval_payload_mismatch"
        );
    }
}
