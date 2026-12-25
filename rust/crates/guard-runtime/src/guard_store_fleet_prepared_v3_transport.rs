//! Exact historical fleet request/response boundary accounting.
use crate::runner_authority_op::{self, KindResult, ERR_INVALID, ERR_TOO_LARGE};
use guard_contracts::{
    RunnerAuthorityRequestV1, RunnerAuthorityResultV1, RUNNER_AUTHORITY_MAX_BYTES,
    RUNNER_AUTHORITY_REQUEST_SCHEMA,
};
use serde_json::{json, Map, Value};

// Python's ensure_ascii=False envelope byte count, including exact float
// spelling. Strings use the same JSON escaping as Python (UTF8, no ASCII
// escape), and sorted vs insertion order has no impact on length.
pub(super) fn utf8_len(value: &Value) -> Option<usize> {
    match value {
        Value::Number(number) => {
            let raw = number.as_str();
            // The strict parser keeps arbitrary precision integer tokens.
            // Never round a >u64 integer through f64 for envelope accounting.
            if !raw.bytes().any(|b| matches!(b, b'.' | b'e' | b'E')) {
                Some(if raw == "-0" { 1 } else { raw.len() })
            } else {
                number
                    .as_f64()
                    .filter(|v| v.is_finite())
                    .map(|v| guard_contracts::python_float_repr(v).len())
            }
        }
        Value::String(text) => serde_json::to_vec(text).ok().map(|v| v.len()),
        Value::Array(items) => items
            .iter()
            .try_fold(2 + items.len().saturating_sub(1), |n, v| {
                Some(n.saturating_add(utf8_len(v)?))
            }),
        Value::Object(entries) => {
            entries
                .iter()
                .try_fold(2 + entries.len().saturating_sub(1), |n, (k, v)| {
                    Some(
                        n.saturating_add(serde_json::to_vec(k).ok()?.len())
                            .saturating_add(1)
                            .saturating_add(utf8_len(v)?),
                    )
                })
        }
        _ => Some(value.to_string().len()),
    }
}

pub(super) fn legacy_request(
    home: &str,
    id: &str,
    kind: &str,
    args: Value,
) -> Result<RunnerAuthorityRequestV1, &'static str> {
    let request = RunnerAuthorityRequestV1 {
        schema: RUNNER_AUTHORITY_REQUEST_SCHEMA.to_owned(),
        request_id: id.to_owned(),
        guard_home: home.to_owned(),
        kind: kind.to_owned(),
        args,
    };
    // Exact canonical request bound, then old strict JSON transport shape and
    // UTF8 envelope size (the normal warm runner-authority budget is 5000 ms).
    runner_authority_op::request_digest(&request)?;
    let envelope =
        json!({"operation": "runner_authority", "deadline_budget_ms": 5000, "request": &request});
    if utf8_len(&envelope).unwrap_or(usize::MAX) > RUNNER_AUTHORITY_MAX_BYTES {
        return Err(ERR_TOO_LARGE);
    }
    crate::strict_json::parse(&serde_json::to_vec(&envelope).map_err(|_| ERR_INVALID)?)
        .map_err(|_| ERR_INVALID)?;
    Ok(request)
}

pub(super) fn old_result(request: &RunnerAuthorityRequestV1) -> KindResult {
    // Same old runner evaluator also enforces its response byte cap.
    let wire = runner_authority_op::evaluate_runner_authority(request).map_err(|_| ERR_INVALID)?;
    let answer: RunnerAuthorityResultV1 = serde_json::from_slice(&wire).map_err(|_| ERR_INVALID)?;
    if answer.status == "ok" && answer.code == "ok" {
        return answer.payload.ok_or(ERR_INVALID);
    }
    if answer.code == ERR_TOO_LARGE {
        return Err(ERR_TOO_LARGE);
    }
    if answer.code == runner_authority_op::ERR_RESPONSE_TOO_LARGE {
        return Err(runner_authority_op::ERR_RESPONSE_TOO_LARGE);
    }
    Err(ERR_INVALID)
}

pub(super) fn canonical_len(value: &Value) -> Option<usize> {
    let mut bytes = Vec::new();
    guard_contracts::write_canonical_json_with_limit(
        value,
        &mut bytes,
        RUNNER_AUTHORITY_MAX_BYTES,
        ERR_INVALID,
    )
    .ok()?;
    Some(bytes.len())
}

pub(super) fn request_cost(
    home: &str,
    kind: &str,
    args: &Map<String, Value>,
    id: &str,
) -> Option<(usize, usize)> {
    let request = RunnerAuthorityRequestV1 {
        schema: RUNNER_AUTHORITY_REQUEST_SCHEMA.to_owned(),
        request_id: id.to_owned(),
        guard_home: home.to_owned(),
        kind: kind.to_owned(),
        args: Value::Object(args.clone()),
    };
    let value = serde_json::to_value(&request).ok()?;
    let ascii = canonical_len(&value)?;
    // Exact default fleet caller always uses 5000ms or 8000ms (cold
    // allowance 3s); both have 4 decimal digits. No caller deadline or
    // custom timeout on this route.
    let envelope =
        json!({"operation":"runner_authority","deadline_budget_ms":5000,"request":value});
    let utf8 = utf8_len(&envelope)?;
    if ascii > RUNNER_AUTHORITY_MAX_BYTES || utf8 > RUNNER_AUTHORITY_MAX_BYTES {
        return None;
    }
    crate::strict_json::parse(&serde_json::to_vec(&envelope).ok()?).ok()?;
    Some((ascii, utf8))
}
