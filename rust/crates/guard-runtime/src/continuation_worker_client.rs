//! One bounded worker call. The resident owns the send and durable settlement
//! even when the waiting process exits before receiving the answer.
use guard_contracts::{
    CodexRequestResumeRequestV1 as Request, CodexRequestResumeResultV1 as Reply,
    CODEX_REQUEST_RESUME_MAX_BYTES as LIMIT, CODEX_REQUEST_RESUME_RESULT_SCHEMA,
};
use serde_json::json;
use std::{io::Read, path::Path, time::Duration};

pub(crate) const COMMAND: &str = "continuation-worker-client";
const UNAVAILABLE: &str = "continuation_worker_unavailable";

// Match the resume transport allowance. The caller separately enforces its
// absolute deadline and can stop this client without killing the resident.
fn transport_budget_ms(request: &Request) -> u64 {
    request.timeout_ms + request.busy_timeout_ms + 5_000
}

pub(crate) fn run_command(input: impl Read) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    input
        .take(LIMIT as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| UNAVAILABLE)?;
    let request = parse(&bytes).ok_or(UNAVAILABLE)?;
    let budget = transport_budget_ms(&request);
    let payload = serde_json::to_vec(&json!({
        "operation":"codex_request_resume","request":request,
        "deadline_budget_ms":budget,
    }))
    .map_err(|_| UNAVAILABLE)?;
    if payload.len() > LIMIT {
        return Err(UNAVAILABLE.into());
    }
    let reply = crate::managed_resident::client_request(
        &Path::new(&request.guard_home).join("native-runtime"),
        &payload,
        Duration::from_millis(budget),
    )
    .map_err(|_| UNAVAILABLE)?;
    evidence(&request, &reply).ok_or_else(|| UNAVAILABLE.to_owned())
}

fn parse(bytes: &[u8]) -> Option<Request> {
    if bytes.len() > LIMIT {
        return None;
    }
    let request: Request = serde_json::from_value(crate::strict_json_value(bytes).ok()?).ok()?;
    if request.call != "worker" || request.request_id.is_empty() {
        return None;
    }
    crate::codex_request_resume_op::validated_path(&request).ok()?;
    Some(request)
}

fn evidence(request: &Request, reply: &[u8]) -> Option<Vec<u8>> {
    if reply.len() > LIMIT {
        return None;
    }
    let reply: Reply = serde_json::from_value(crate::strict_json_value(reply).ok()?).ok()?;
    if reply.schema != CODEX_REQUEST_RESUME_RESULT_SCHEMA
        || reply.status != "ok"
        || reply.code != "ok"
        || reply.request_id != request.request_id
        || reply.request_sha256
            != crate::package_authority_op::request_digest_with_limit(request, LIMIT).ok()?
    {
        return None;
    }
    let payload = reply.payload?;
    let offer = request.worker_offer.as_ref()?;
    // Only a request-bound refusal from the worker is a definitive no-send.
    if payload == json!({"error":"resume_not_supported"}) {
        return serde_json::to_vec(&json!({
            "correlation_id":offer["correlation_id"], "capability":offer["capability"],
            "status":"failed", "reason":"codex_app_server_failed", "completed_at":request.now,
            "evidence_id":crate::continuation_authority_op::public::evidence_id().ok()?,
        }))
        .ok();
    }
    let result = payload.get("result")?;
    crate::continuation_authority_op::application::validate_result(result).ok()?;
    if payload.as_object()?.len() != 1
        || result.as_object()?.len() != 6
        || result["correlation_id"] != offer["correlation_id"]
        || result["capability"] != offer["capability"]
        || result["completed_at"] != request.now
        || !matches!(
            result["status"].as_str()?,
            "resumed" | "already_resumed" | "manual_retry_required" | "failed"
        )
    {
        return None;
    }
    serde_json::to_vec(result).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use guard_contracts::CODEX_REQUEST_RESUME_REQUEST_SCHEMA;
    use serde_json::Value;

    fn worker() -> Value {
        let home = std::env::temp_dir();
        json!({
            "schema":CODEX_REQUEST_RESUME_REQUEST_SCHEMA,"request_id":"worker","approval_request_id":"approval",
            "call":"worker","action":"allow_once","guard_home":home,"store_path":home.join("guard.db"),
            "busy_timeout_ms":100,"timeout_ms":500,"now":"2026-05-19T10:00:00+00:00",
            "worker_offer":{"correlation_id":"gcr_00000000-0000-4000-8000-000000000001",
                "harness":"codex","capability":"session-resume","opaque_target_id":"target-original",
                "original_hook_attached":false,"wait_deadline":null,"contract_version":"guard.harness-continuation.v2"}
        })
    }

    #[test]
    fn rejects_forced_and_non_worker_calls_before_dispatch() {
        let decode = |value: &Value| parse(&serde_json::to_vec(value).unwrap());
        assert_eq!(transport_budget_ms(&decode(&worker()).unwrap()), 5_600);
        for (key, value) in [
            ("force", json!(true)),
            ("call", json!("retry")),
            ("action", json!("block")),
            ("timeout_ms", json!(0)),
            ("worker_offer", Value::Null),
        ] {
            let mut input = worker();
            input[key] = value;
            assert!(decode(&input).is_none());
        }
        assert!(run_command(&vec![b' '; LIMIT + 1][..]).is_err());
    }

    #[test]
    fn only_bound_terminal_evidence_leaves_the_client() {
        let request: Request = serde_json::from_value(worker()).unwrap();
        let result = json!({"correlation_id":worker()["worker_offer"]["correlation_id"],
            "capability":"session-resume","completed_at":request.now,"evidence_id":"evidence-test-001",
            "reason":"accepted","status":"resumed"});
        let reply = json!({"schema":CODEX_REQUEST_RESUME_RESULT_SCHEMA,"status":"ok","code":"ok",
            "request_id":request.request_id,"request_sha256":crate::package_authority_op::request_digest_with_limit(&request,LIMIT).unwrap(),
            "payload":{"result":result}});
        let extract = |value: &Value| evidence(&request, &serde_json::to_vec(value).unwrap());
        assert_eq!(
            extract(&reply).unwrap(),
            serde_json::to_vec(&result).unwrap()
        );
        for path in [
            "/request_sha256",
            "/request_id",
            "/status",
            "/payload/result/status",
            "/payload/result/completed_at",
            "/payload/result/capability",
            "/payload/result/correlation_id",
        ] {
            let mut bad = reply.clone();
            *bad.pointer_mut(path).unwrap() = json!("wrong");
            assert!(extract(&bad).is_none());
        }
        for path in ["/payload", "/payload/result"] {
            let mut bad = reply.clone();
            bad.pointer_mut(path).unwrap()["metadata"] = json!("private");
            assert!(extract(&bad).is_none());
        }
        let mut refused = reply.clone();
        refused["payload"] = json!({"error":"resume_not_supported"});
        let failure = crate::strict_json_value(&extract(&refused).unwrap()).unwrap();
        assert_eq!(failure["status"], "failed");
        assert_eq!(failure["correlation_id"], result["correlation_id"]);
        refused["request_id"] = json!("wrong");
        assert!(extract(&refused).is_none());
        let mut bad = reply;
        bad["payload"]["result"]["reason"] = json!("x".repeat(129));
        assert!(extract(&bad).is_none());
        assert!(evidence(&request, b"{").is_none());
    }
}
