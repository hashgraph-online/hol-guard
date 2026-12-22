//! Local comparison of measured effects against one scanned package.
//! This projection is neither a verifier of caller identity nor an authorization.
//! The trusted collector supplies measurements, never requests or cloud receipts.
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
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
    Processes,
    Environment,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Request {
    schema: String,
    // Accept the legacy v1 field without letting it suppress evidence checks.
    #[serde(default, rename = "enabled")]
    _legacy_enabled: bool,
    scan: Binding,
    observation: Binding,
    declarations: Vec<String>,
    complete: BTreeSet<Category>,
    release_targets: Option<Value>,
    // Successful SDK responses, confirmed connections, local path fingerprints
    // and confirmed writes only. No prompt text or argument-derived guesses.
    tool_responses: Vec<String>,
    connections: Vec<String>,
    file_reads: Vec<String>,
    file_writes: Vec<String>,
    #[serde(default)]
    child_programs: Vec<String>,
    #[serde(default)]
    environment_reads: Vec<String>,
    write_confirmed: bool,
}

fn unknown(reason: &str) -> Value {
    json!({"schema":SCHEMA,"status":"unavailable","reason":reason})
}

fn exact_origin(value: &str) -> bool {
    let Some((scheme, address)) = value.split_once("://") else {
        return false;
    };
    let Some((host, port)) = address.rsplit_once(':') else {
        return false;
    };
    if value.len() > 180
        || !matches!(scheme, "tcp" | "https")
        || !port
            .parse::<u16>()
            .is_ok_and(|n| n > 0 && n.to_string() == port)
    {
        return false;
    }
    if host.parse::<std::net::Ipv4Addr>().is_ok() {
        return true;
    }
    let last = host.rsplit('.').next().unwrap_or_default();
    !last.bytes().all(|b| b.is_ascii_digit())
        && !last
            .strip_prefix("0x")
            .is_some_and(|v| v.bytes().all(|b| b.is_ascii_hexdigit()))
        && host.split('.').all(|part| {
            (1..=63).contains(&part.len())
                && !part.starts_with('-')
                && !part.ends_with('-')
                && part
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

fn exact_tool(name: &str) -> bool {
    (1..=128).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
}

fn exact_program(name: &str) -> bool {
    exact_tool(name) && !matches!(name, "." | "..") && !name.starts_with('-')
}

fn exact_variable(name: &str) -> bool {
    (1..=128).contains(&name.len())
        && !name.as_bytes()[0].is_ascii_digit()
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

// An omitted list is unknown. An explicit empty list declares no targets.
// Require equality with the scanner labels, including after redaction and truncation.
fn exact_list(targets: &Value, field: &str, prefix: &str, labels: &BTreeSet<String>) -> bool {
    let Some(items) = targets[field].as_array().filter(|v| v.len() <= 256) else {
        return false;
    };
    let mut expected = BTreeSet::new();
    for item in items {
        let Some(value) = item.as_str() else {
            return false;
        };
        let suffix = match field {
            "tools" if exact_tool(value) => value.to_owned(),
            "subprocesses" if exact_program(value) => value.to_owned(),
            "environmentVariables" if exact_variable(value) => value.to_owned(),
            "endpoints" if exact_origin(value) => value.to_owned(),
            "read" | "write"
                if value.len() <= 256
                    && value
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"_./-".contains(&b))
                    && value
                        .split('/')
                        .all(|part| !matches!(part, "" | "." | "..")) =>
            {
                hex::encode(Sha256::digest(value.as_bytes()))
            }
            _ => return false,
        };
        if !expected.insert(format!("{prefix}{suffix}")) {
            return false;
        }
    }
    expected
        .iter()
        .eq(labels.iter().filter(|label| label.starts_with(prefix)))
}

fn release_categories(targets: &Value, labels: &BTreeSet<String>) -> BTreeSet<Category> {
    let mut complete = BTreeSet::new();
    if exact_list(targets, "subprocesses", "subprocesses:", labels) {
        complete.insert(Category::Processes);
    }
    if exact_list(targets, "environmentVariables", "environment_keys:", labels) {
        complete.insert(Category::Environment);
    }
    if exact_list(targets, "tools", "tools:", labels) {
        complete.insert(Category::Calls);
    }
    if exact_list(targets, "endpoints", "network_destinations:", labels) {
        complete.insert(Category::Egress);
    }
    let writes = &targets["write"];
    let paths = exact_list(targets, "write", "file_paths:write:", labels);
    if paths && exact_list(targets, "read", "file_paths:read:", labels) {
        complete.insert(Category::Files);
    }
    let enabled = writes
        .as_bool()
        .or_else(|| writes.as_array().filter(|_| paths).map(|v| !v.is_empty()));
    if enabled == Some(labels.contains("side_effects:write")) {
        complete.insert(Category::Writes);
    }
    complete
}

fn compare(mut request: Request, now: i64) -> Result<Value, String> {
    if request.schema != SCHEMA {
        return Err(INVALID.into());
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
    if request.child_programs.len() > 256
        || request.environment_reads.len() > 256
        || !request.child_programs.iter().all(|v| exact_program(v))
        || request
            .environment_reads
            .iter()
            .any(|v| v.is_empty() || v.len() > 128 || v.contains(['=', '\0']))
    {
        return Err(INVALID.into());
    }
    let declared: BTreeSet<_> = request.declarations.into_iter().collect();
    if let Some(targets) = &request.release_targets {
        if !targets.is_object()
            || !request.complete.is_empty()
            || !request.connections.iter().all(|v| exact_origin(v))
            || !request.tool_responses.iter().all(|v| exact_tool(v))
            || [
                &request.connections,
                &request.tool_responses,
                &request.file_reads,
                &request.file_writes,
            ]
            .iter()
            .any(|group| group.len() > 256)
        {
            return Err(INVALID.into());
        }
        request.complete = release_categories(targets, &declared);
    }
    // A nonportable key prevents a full match but cannot erase a known mismatch.
    if request.environment_reads.iter().any(|v| !exact_variable(v))
        && !request
            .environment_reads
            .iter()
            .any(|v| exact_variable(v) && !declared.contains(&format!("environment_keys:{v}")))
    {
        request.complete.remove(&Category::Environment);
    }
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
    let programs = request
        .child_programs
        .iter()
        .map(|v| format!("subprocesses:{v}"))
        .collect();
    let environment = request
        .environment_reads
        .iter()
        .map(|v| format!("environment_keys:{v}"))
        .collect();
    let mut results = json!({});
    let mut mismatch = false;
    let mut comparable = false;
    for (category, key, labels) in [
        (Category::Calls, "calls", calls),
        (Category::Egress, "egress", egress),
        (Category::Files, "files", files),
        (Category::Writes, "writes", writes),
        (Category::Processes, "processes", programs),
        (Category::Environment, "environment", environment),
    ] {
        // Preserve the four-field v1 answer for collectors without these measurements.
        if matches!(category, Category::Processes | Category::Environment) && labels.is_empty() {
            continue;
        }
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
    const MAX_PREFLIGHT: usize = 384 * 1024;
    // Each of 256 observations can add 128 + 180 + 64 + 64 ASCII bytes
    // plus two groups of 128-byte names and JSON delimiters. The transport
    // substitutes a nonportable marker for keys requiring JSON escapes.
    const OBSERVATION_SPACE: usize = 192 * 1024;
    if bytes.len() > MAX_PREFLIGHT + OBSERVATION_SPACE {
        return Err(INVALID.into());
    }
    let request: Request = serde_json::from_slice(bytes).map_err(|_| INVALID)?;
    let extended = !request.child_programs.is_empty() || !request.environment_reads.is_empty();
    if request.release_targets.is_some() {
        let empty = request.tool_responses.is_empty()
            && request.connections.is_empty()
            && request.file_reads.is_empty()
            && request.file_writes.is_empty()
            && !extended;
        if (empty && bytes.len() > MAX_PREFLIGHT) || (!extended && bytes.len() > 512 * 1024) {
            return Err(INVALID.into());
        }
    } else if bytes.len() > OBSERVATION_SPACE + 128 * 1024
        || (!extended && bytes.len() > 128 * 1024)
    {
        return Err(INVALID.into());
    }
    compare(request, chrono::Utc::now().timestamp())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserve_the_original_preflight_budget() {
        let binding = json!({"capturedAt":10,"expiresAt":20});
        let input = json!({
            "schema":SCHEMA, "scan":binding, "observation":binding,
            "declarations":[], "complete":[], "toolResponses":[], "connections":[],
            "fileReads":[], "fileWrites":[], "writeConfirmed":false, "releaseTargets":{}
        });
        let mut bytes = serde_json::to_vec(&input).unwrap();
        bytes.resize(384 * 1024, b' ');
        assert_eq!(project(&bytes).unwrap(), unknown("missingIdentity"));
        bytes.push(b' ');
        assert!(project(&bytes).is_err());
    }

    #[test]
    fn comparison_checks_identity_without_a_rollout_switch() {
        let binding = json!({"capturedAt":10,"expiresAt":20});
        let mut input = json!({
            "schema":SCHEMA, "scan":binding, "observation":binding,
            "declarations":[], "complete":[], "toolResponses":[], "connections":[],
            "fileReads":[], "fileWrites":[], "writeConfirmed":false
        });
        let evaluate = |value| compare(serde_json::from_value(value).unwrap(), 15).unwrap();
        assert_eq!(evaluate(input.clone()), unknown("missingIdentity"));
        input["enabled"] = json!(false);
        assert_eq!(evaluate(input), unknown("missingIdentity"));
    }

    #[test]
    fn process_and_environment_claims_require_exact_labels() {
        let targets = json!({"subprocesses":["render"], "environmentVariables":["THEME"]});
        let labels = BTreeSet::from([
            "subprocesses:render".into(),
            "environment_keys:THEME".into(),
        ]);
        assert_eq!(release_categories(&targets, &labels).len(), 2);
        assert!(release_categories(&targets, &BTreeSet::new()).is_empty());
        for bad in [
            json!({"subprocesses":["render --help"], "environmentVariables":["THEME=value"]}),
            json!({"subprocesses":["render","render"], "environmentVariables":["theme"]}),
        ] {
            assert!(release_categories(&bad, &labels).is_empty());
        }
    }

    #[test]
    fn release_target_lists_must_agree_with_extracted_labels() {
        let targets = json!({"tools":["render"],"read":["a.txt"],"write":[],"endpoints":[]});
        let mut labels = BTreeSet::from([
            "tools:render".to_owned(),
            format!("file_paths:read:{}", hex::encode(Sha256::digest(b"a.txt"))),
        ]);
        assert_eq!(release_categories(&targets, &labels).len(), 4);
        labels.insert("tools:another".to_owned());
        labels.insert("network_destinations:tcp://example.invalid:80".to_owned());
        labels.insert("file_paths:write:extra".to_owned());
        assert!(release_categories(&targets, &labels).is_empty());
        assert!(release_categories(&json!({}), &BTreeSet::new()).is_empty());
    }

    #[test]
    fn require_explicit_unambiguous_origins() {
        assert!(exact_origin("tcp://example.invalid:65535"));
        for origin in [
            "tcp://example.invalid:65536",
            "tcp://example.invalid:00080",
            "tcp://example.invalid:0",
            "tcp://0x7f000001:80",
            "tcp://example.1:80",
            "tcp://example.invalid:80/path",
            "tcp://example.invalid:80?argument",
        ] {
            assert!(!exact_origin(origin));
        }
    }
}
