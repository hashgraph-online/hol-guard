//! Native validation of existing public MCP task absence receipts. No IO;
//! matching digests establish consistency, not reporter authentication.
use guard_runtime_pyjson::{escaped_code_points, float_repr, PyVal};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

const MAX_ROWS: usize = 4096;
const MAX_BYTES: usize = 512 * 1024;
const TASK: &str = "capability:tasks";
const STDIO: &str = "transport:stdio";

const BEHAVIOR: &[&str] = &[
    "type",
    "producer",
    "scannerVersion",
    "rulesetVersion",
    "sourceRevision",
    "packageDigest",
    "surfaceDigest",
    "collectedAt",
    "expiresAt",
    "redactionState",
    "coverage",
    "verificationPass",
    "receipts",
    "evidenceHash",
];
const RECEIPT: &[&str] = &[
    "name",
    "transport",
    "protocolVersion",
    "capabilities",
    "evidenceHash",
    "redacted",
    "timedOut",
    "exitCode",
    "capturedStdoutBytes",
    "capturedStderrBytes",
    "discoveryComplete",
    "toolInventorySha256",
];

fn get<'a>(value: &'a PyVal, key: &str) -> &'a PyVal {
    value.get(key).unwrap_or(&PyVal::Null)
}
fn text(value: &PyVal, key: &str, expected: &str) -> bool {
    get(value, key).as_str() == Some(expected)
}
fn flag(value: &PyVal, key: &str, expected: bool) -> bool {
    get(value, key) == &PyVal::Bool(expected)
}
fn digest(value: &PyVal) -> bool {
    value.as_str().is_some_and(|s| {
        s.len() == 64
            && s.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}
fn public_observation(label: &str) -> bool {
    matches!(
        label,
        "transport:stdio"
            | "transport:streamable-http"
            | "transport:runtime"
            | "capability:tools"
            | "capability:resources"
            | "capability:prompts"
            | "capability:logging"
            | "capability:completions"
            | "capability:tasks"
            | "capability:extensions"
    )
}
fn allowed_keys(value: &PyVal, keys: &[&str]) -> bool {
    value.as_dict().is_some_and(|entries| {
        entries.len() <= keys.len() && entries.iter().all(|(k, _)| keys.contains(&k.as_str()))
    })
}
fn char_debit(s: &str) -> Option<usize> {
    escaped_code_points(s).try_fold(0usize, |total, cp| {
        total.checked_add(if cp > 0xffff { 12 } else { 6 })
    })
}

fn bounded(value: &PyVal) -> bool {
    let mut stack = vec![(value, 0)];
    let (mut rows, mut size) = (MAX_ROWS, MAX_BYTES);
    while let Some((item, depth)) = stack.pop() {
        let Some(next) = rows.checked_sub(1) else {
            return false;
        };
        rows = next;
        let Some(next) = size.checked_sub(8) else {
            return false;
        };
        size = next;
        if depth > 16 {
            return false;
        }
        match item {
            PyVal::Str(s) => {
                let Some(cost) = char_debit(s) else {
                    return false;
                };
                let Some(next) = size.checked_sub(cost) else {
                    return false;
                };
                size = next;
            }
            PyVal::Dict(entries) => {
                if entries.len().saturating_mul(2).saturating_add(stack.len()) > rows {
                    return false;
                }
                // Keys are charged as separate string nodes, at their value depth.
                for (key, val) in entries {
                    let Some(next) = rows.checked_sub(1) else {
                        return false;
                    };
                    rows = next;
                    if depth + 1 > 16 {
                        return false;
                    }
                    let Some(cost) = char_debit(key).and_then(|n| n.checked_add(8)) else {
                        return false;
                    };
                    let Some(next) = size.checked_sub(cost) else {
                        return false;
                    };
                    size = next;
                    stack.push((val, depth + 1));
                }
            }
            PyVal::List(items) => {
                if items.len().saturating_add(stack.len()) > rows {
                    return false;
                }
                stack.extend(items.iter().map(|v| (v, depth + 1)));
            }
            PyVal::Int(digits) => {
                if digits
                    .strip_prefix('-')
                    .unwrap_or(digits)
                    .parse::<u64>()
                    .is_err()
                {
                    return false;
                }
                let Some(next) = size.checked_sub(digits.len()) else {
                    return false;
                };
                size = next;
            }
            PyVal::Float(number) => {
                if !number.is_finite() {
                    return false;
                }
                let Some(next) = size.checked_sub(float_repr(*number).len()) else {
                    return false;
                };
                size = next;
            }
            PyVal::Null | PyVal::Bool(_) => (),
        }
    }
    true
}

fn ascii_string(s: &str, out: &mut Vec<u8>) {
    if !s.contains(guard_runtime_pyjson::SURROGATE_ESCAPE) {
        guard_contracts::write_json_string(s, out);
        return;
    }
    out.push(b'"');
    for cp in escaped_code_points(s) {
        if let Some(c) = char::from_u32(cp) {
            let mut encoded = [0u8; 4];
            let mut scalar = Vec::new();
            guard_contracts::write_json_string(c.encode_utf8(&mut encoded), &mut scalar);
            out.extend_from_slice(&scalar[1..scalar.len() - 1]);
        } else {
            out.extend_from_slice(format!("\\u{cp:04x}").as_bytes());
        }
    }
    out.push(b'"');
}

fn canonical(value: &PyVal, out: &mut Vec<u8>, limit: usize) -> bool {
    match value {
        PyVal::Null => out.extend_from_slice(b"null"),
        PyVal::Bool(true) => out.extend_from_slice(b"true"),
        PyVal::Bool(false) => out.extend_from_slice(b"false"),
        PyVal::Int(digits) => out.extend_from_slice(digits.as_bytes()),
        PyVal::Float(number) if number.is_finite() => {
            out.extend_from_slice(float_repr(*number).as_bytes())
        }
        PyVal::Float(_) => return false,
        PyVal::Str(s) => ascii_string(s, out),
        PyVal::List(items) => {
            out.push(b'[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(b',')
                }
                if !canonical(item, out, limit) {
                    return false;
                }
            }
            out.push(b']');
        }
        PyVal::Dict(entries) => {
            let mut entries = entries.iter().collect::<Vec<_>>();
            entries.sort_by(|(a, _), (b, _)| escaped_code_points(a).cmp(escaped_code_points(b)));
            out.push(b'{');
            for (i, (key, v)) in entries.into_iter().enumerate() {
                if i > 0 {
                    out.push(b',')
                }
                ascii_string(key, out);
                out.push(b':');
                if !canonical(v, out, limit) {
                    return false;
                }
            }
            out.push(b'}');
        }
    }
    out.len() <= limit
}
fn hash(value: &PyVal, limit: usize) -> Option<String> {
    let mut out = Vec::new();
    canonical(value, &mut out, limit).then(|| format!("{:x}", Sha256::digest(out)))
}

fn numeric_eq(left: &PyVal, right: &PyVal) -> bool {
    fn int(v: &PyVal) -> Option<&str> {
        match v {
            PyVal::Int(n) => Some(n),
            PyVal::Bool(false) => Some("0"),
            PyVal::Bool(true) => Some("1"),
            _ => None,
        }
    }
    match (int(left), int(right), left, right) {
        (Some(a), Some(b), _, _) => a == b,
        (Some(a), None, _, PyVal::Float(b)) | (None, Some(a), PyVal::Float(b), _) => {
            b.is_finite()
                && b.fract() == 0.0
                && (if *b == 0.0 {
                    "0".to_string()
                } else {
                    format!("{b:.0}")
                }) == a
        }
        _ => left == right,
    }
}
fn equal(left: &PyVal, right: &PyVal) -> bool {
    match (left, right) {
        (PyVal::List(a), PyVal::List(b)) => {
            a.len() == b.len() && a.iter().zip(b).all(|(a, b)| equal(a, b))
        }
        (PyVal::Dict(a), PyVal::Dict(b)) => {
            a.len() == b.len()
                && a.iter().all(|(k, v)| {
                    b.iter()
                        .find(|(key, _)| key == k)
                        .is_some_and(|(_, w)| equal(v, w))
                })
        }
        _ => numeric_eq(left, right),
    }
}

fn snapshot_valid(snapshot: &PyVal) -> Option<&[PyVal]> {
    let declared = get(snapshot, "declared").as_list()?;
    let observed = get(snapshot, "observed").as_list()?;
    if declared.len() > 512
        || observed.len() > 10
        || declared.is_empty() && observed.is_empty()
        || !declared.iter().all(|v| {
            v.as_str()
                .is_some_and(|s| !s.is_empty() && escaped_code_points(s).count() <= 512)
        })
        || !observed
            .iter()
            .all(|v| v.as_str().is_some_and(public_observation))
        || observed.iter().any(|v| v.as_str() == Some(STDIO))
            && !flag(snapshot, "stdioDiscoveryVerified", true)
    {
        return None;
    }
    let payload = PyVal::Dict(vec![
        ("declared".to_owned(), PyVal::List(declared.to_vec())),
        ("observed".to_owned(), PyVal::List(observed.to_vec())),
    ]);
    // A snapshot may have up to 512 labels of 512 codepoints, which is
    // larger than behavior evidence. The caller's wire is separately bounded.
    let computed = hash(&payload, 4 * 1024 * 1024)?;
    (get(snapshot, "digest").as_str() == Some(computed.as_str())).then_some(observed)
}

fn consistent(entry: &PyVal, artifact: &PyVal) -> bool {
    if !text(entry, "producer", "plugin-scanner")
        || !["scannerVersion", "rulesetVersion"]
            .iter()
            .all(|k| get(entry, k).as_str().is_some_and(|s| !s.is_empty()))
        || get(entry, "coverage").as_dict().is_none()
        || !text(entry, "redactionState", "redacted")
        || !flag(entry, "verificationPass", true)
        || !["sourceRevision", "packageDigest"]
            .iter()
            .all(|k| entry.get(k).is_some_and(|v| equal(v, get(artifact, k))))
        || !equal(get(entry, "surfaceDigest"), get(artifact, "surfaceDigest"))
        || get(entry, "surfaceDigest") != &PyVal::Null && !digest(get(entry, "surfaceDigest"))
        || !digest(get(entry, "evidenceHash"))
    {
        return false;
    }
    let Some(entries) = entry.as_dict() else {
        return false;
    };
    let body = PyVal::Dict(
        entries
            .iter()
            .filter(|(k, _)| k != "evidenceHash")
            .cloned()
            .collect(),
    );
    hash(&body, MAX_BYTES).as_deref() == get(entry, "evidenceHash").as_str()
}

pub(super) fn measured(snapshot: &PyVal, evidence: &PyVal, artifact: &PyVal) -> bool {
    let Some(observed) = snapshot_valid(snapshot) else {
        return false;
    };
    if observed.iter().any(|v| v.as_str() == Some(TASK))
        || !observed.iter().any(|v| v.as_str() == Some(STDIO))
    {
        return false;
    }
    let Some(evidence) = evidence.as_list() else {
        return false;
    };
    if evidence.len() > MAX_ROWS {
        return false;
    }
    let mut behaviors = Vec::new();
    for entry in evidence {
        if text(entry, "type", "static") {
            continue;
        }
        if !text(entry, "type", "behavior") || !allowed_keys(entry, BEHAVIOR) {
            return false;
        }
        behaviors.push(entry.clone());
    }
    if behaviors.is_empty() || !bounded(&PyVal::List(behaviors.clone())) {
        return false;
    }
    let mut expected = BTreeSet::from([STDIO.to_owned()]);
    let mut count = 0;
    for entry in &behaviors {
        if !consistent(entry, artifact) {
            return false;
        }
        let Some(receipts) = get(entry, "receipts").as_list() else {
            return false;
        };
        if receipts.is_empty() || count + receipts.len() > MAX_ROWS {
            return false;
        }
        count += receipts.len();
        for receipt in receipts {
            let Some(caps) = get(receipt, "capabilities").as_list() else {
                return false;
            };
            if !allowed_keys(receipt, RECEIPT)
                || get(receipt, "name") != &PyVal::Null
                || !text(receipt, "transport", "stdio")
                || !text(receipt, "protocolVersion", "2025-11-25")
                || !flag(receipt, "discoveryComplete", true)
                || !flag(receipt, "timedOut", false)
                || !flag(receipt, "redacted", true)
                || !matches!(get(receipt,"exitCode"),PyVal::Int(n) if n=="0")
                || !digest(get(receipt, "evidenceHash"))
                || caps.len() > 10
            {
                return false;
            }
            for cap in caps {
                let Some(cap) = cap.as_str() else {
                    return false;
                };
                let label = format!("capability:{cap}");
                if label == TASK || !public_observation(&label) {
                    return false;
                }
                expected.insert(label);
            }
        }
    }
    count > 0
        && observed
            .iter()
            .map(PyVal::as_str)
            .eq(expected.iter().map(|s| Some(s.as_str())))
}

pub(crate) const FEATURE: &str = "native-scanner-release-task-absence-v1";
pub(crate) const COMMAND: &str = "scanner-release-task-absence";
const SCHEMA: &str = "guard.scanner-release-task-absence.v1";
const MAX_WIRE: usize = 5 * 1024 * 1024;
const INVALID: &str = "invalid scanner task absence request";

pub(crate) fn project(input: &[u8]) -> Result<serde_json::Value, String> {
    if input.len() > MAX_WIRE {
        return Err(INVALID.into());
    }
    let raw = std::str::from_utf8(input).map_err(|_| INVALID)?;
    let root =
        guard_runtime_pyjson::read_string_fields(raw, ["schema"], 4300).map_err(|_| INVALID)?;
    // Reject excessive nesting before allocating a recursive value. Public
    // behavior records already impose a much smaller depth of sixteen.
    if root.depth > 32 || root.values.and_then(|v| v[0].clone()).as_deref() != Some(SCHEMA) {
        return Err(INVALID.into());
    }
    let request = guard_runtime_pyjson::parse_strict_unique(raw, 4300).map_err(|_| INVALID)?;
    if request.as_dict().is_none_or(|items| items.len() != 4)
        || !["schema", "snapshot", "evidence", "artifact"]
            .iter()
            .all(|name| request.get(name).is_some())
    {
        return Err(INVALID.into());
    }
    let result = measured(
        get(&request, "snapshot"),
        get(&request, "evidence"),
        get(&request, "artifact"),
    );
    Ok(
        serde_json::json!({ "schema":SCHEMA, "request_sha256":format!("{:x}",Sha256::digest(input)), "measured":result }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    #[test]
    fn historical_task_absence_and_size_oracle() {
        let mut data = String::new();
        flate2::read::GzDecoder::new(include_bytes!("../task-absence-oracle.json.gz").as_slice())
            .read_to_string(&mut data)
            .unwrap();
        let rows = guard_runtime_pyjson::parse_strict_unique(&data, 4300).unwrap();
        for row in rows.as_list().unwrap() {
            let actual = match get(row, "op").as_str().unwrap() {
                "measure" => measured(
                    get(row, "snapshot"),
                    get(row, "evidence"),
                    get(row, "artifact"),
                ),
                "bounded" => bounded(get(row, "value")),
                other => panic!("unknown oracle {other}"),
            };
            assert_eq!(&PyVal::Bool(actual), get(row, "expected"));
        }
    }
}
