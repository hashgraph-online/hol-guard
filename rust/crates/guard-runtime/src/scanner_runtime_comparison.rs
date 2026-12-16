//! Local comparison of measured effects against one scanned package.
//! This projection is neither a verifier of caller identity nor an authorization.
//! The trusted collector supplies measurements, never requests or cloud receipts.
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::BTreeSet;

pub(crate) const FEATURE: &str = "native-scanner-runtime-comparison-v1";
pub(crate) const COMMAND: &str = "scanner-runtime-comparison";
const SCHEMA: &str = "guard.scanner-runtime-comparison.v1";
const INVALID: &str = "invalid scanner runtime comparison";
const MAX_AGE_SECONDS: i64 = 86_400;

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Binding {
    revision: Option<String>,
    measured_sha256: Option<String>,
    captured_at: i64,
    expires_at: i64,
}

fn hex_id(s: &str, lengths: &[usize]) -> bool {
    lengths.contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        && s.bytes().any(|b| b != b'0')
}

impl Binding {
    fn identified(&self) -> bool {
        self.revision
            .as_deref()
            .is_some_and(|v| hex_id(v, &[40, 64]))
            && self
                .measured_sha256
                .as_deref()
                .is_some_and(|v| hex_id(v, &[64]))
    }

    fn fresh(&self, now: i64) -> bool {
        self.captured_at > 0
            && self.captured_at <= now
            && now < self.expires_at
            && now.saturating_sub(self.captured_at) < MAX_AGE_SECONDS
    }
}

#[derive(Deserialize, PartialEq, Eq, PartialOrd, Ord, Clone, Copy)]
#[serde(rename_all = "camelCase")]
enum Category {
    Calls,
    Egress,
    Files,
    Writes,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Request {
    schema: String,
    enabled: bool,
    scan: Binding,
    observation: Binding,
    declarations: Vec<String>,
    complete: BTreeSet<Category>,
    // Successful SDK responses, confirmed connections, local path fingerprints
    // and confirmed writes only. No prompt text or argument-derived guesses.
    tool_responses: Vec<String>,
    connections: Vec<String>,
    file_reads: Vec<String>,
    file_writes: Vec<String>,
    write_confirmed: bool,
}

fn unknown(reason: &str) -> Value {
    json!({"schema":SCHEMA,"status":"unavailable","reason":reason})
}

fn compare(request: Request, now: i64) -> Result<Value, String> {
    if request.schema != SCHEMA {
        return Err(INVALID.into());
    }
    if !request.enabled {
        return Ok(unknown("disabled"));
    }
    let scan = &request.scan;
    let observation = &request.observation;
    if !scan.identified() || !observation.identified() {
        return Ok(unknown("missingIdentity"));
    }
    if scan.revision != observation.revision || scan.measured_sha256 != observation.measured_sha256
    {
        return Ok(unknown("differentRelease"));
    }
    if !scan.fresh(now) || !observation.fresh(now) {
        return Ok(unknown("staleEvidence"));
    }
    let valid = |v: &String| {
        !v.is_empty() && v.len() <= 512 && v.trim() == v && !v.chars().any(char::is_control)
    };
    if request.declarations.len() >= 512 || !request.declarations.iter().all(valid) {
        return Ok(unknown("incompleteDeclarations"));
    }
    if !request
        .tool_responses
        .iter()
        .chain(&request.connections)
        .all(valid)
        || !request
            .file_reads
            .iter()
            .chain(&request.file_writes)
            .all(|v| hex_id(v, &[64]))
    {
        return Err(INVALID.into());
    }
    let declared: BTreeSet<_> = request.declarations.into_iter().collect();
    let calls = request
        .tool_responses
        .iter()
        .map(|v| format!("tools:{v}"))
        .collect();
    let egress = request
        .connections
        .iter()
        .map(|v| format!("network_destinations:{v}"))
        .collect();
    let files = request
        .file_reads
        .iter()
        .map(|v| format!("file_paths:read:{v}"))
        .chain(
            request
                .file_writes
                .iter()
                .map(|v| format!("file_paths:write:{v}")),
        )
        .collect();
    let mut writes = Vec::new();
    if request.write_confirmed || !request.file_writes.is_empty() {
        writes.push("side_effects:write".to_owned());
    }
    let mut results = json!({});
    let mut mismatch = false;
    let mut comparable = false;
    for (category, key, labels) in [
        (Category::Calls, "calls", calls),
        (Category::Egress, "egress", egress),
        (Category::Files, "files", files),
        (Category::Writes, "writes", writes),
    ] {
        let state = if labels.is_empty() {
            "unobserved"
        } else if !request.complete.contains(&category) {
            "unknown"
        } else if labels.iter().all(|v| declared.contains(v)) {
            comparable = true;
            "matched"
        } else {
            mismatch = true;
            "undeclared"
        };
        results[key] = json!(state);
    }
    // One action can cross multiple boundaries. Return one review decision and
    // never serialize local identifiers, targets, proof material or a score.
    let status = if mismatch {
        "review"
    } else if comparable {
        "compared"
    } else {
        "unknown"
    };
    Ok(json!({"schema":SCHEMA, "status":status, "effects":results}))
}

pub(crate) fn project(bytes: &[u8]) -> Result<Value, String> {
    if bytes.len() > 128 * 1024 {
        return Err(INVALID.into());
    }
    let request = serde_json::from_slice(bytes).map_err(|_| INVALID)?;
    compare(request, chrono::Utc::now().timestamp())
}
