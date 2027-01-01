//! Release evidence composition from already-public, filtered facts.
//! No raw manifest, command arguments, URL queries, header values, scanner
//! findings, source paths, identity credentials, or checkout access here.

use guard_contracts::{write_canonical_json, write_json_string};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Number, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::sync::LazyLock;

pub(crate) const COMMAND: &str = "plugin-release-evidence";
pub(crate) const FEATURE: &str = "native-plugin-release-evidence-v1";
const SCHEMA: &str = "guard.plugin-release-public-facts.v1";
const RELEASE_SCHEMA: &str = "plugin-release/v1";
const INVALID: &str = "plugin_release_public_facts_invalid";
const CLAIM: &str = concat!(
    "This commit was scanned by HOL Guard and checked by the HOL Plugin Kit under the recorded ",
    "versions, and the evidence carries a GitHub-signed provenance attestation. It does not mean ",
    "vulnerability-free, and packaged runtimes were not load-tested."
);

static REPOSITORY: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$").unwrap());
static IDENTIFIER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[a-zA-Z0-9_][a-zA-Z0-9_.+-]{0,199}$").unwrap());
static PACKAGE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^(?:@[a-z0-9][a-z0-9._~-]*/)?[A-Za-z0-9][A-Za-z0-9._~-]*(?:(?:@|==)[A-Za-z0-9._+~^-]+)?$",
    )
    .unwrap()
});
static ENV_NAME: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$").unwrap());
static CREDENTIAL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:^|[.@/=])(?:gh[pousr]_|github_pat_|npm_|sk[-_]|xox[baprs]-)").unwrap()
});
static DNS_LABEL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$").unwrap());
static UTC_STAMP: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{6})?Z$").unwrap()
});

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Server {
    name: String,
    transport: String,
    command: Option<String>,
    package: Option<String>,
    host: Option<String>,
    env_vars: Vec<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Runtime {
    runtime: String,
    supported: bool,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Dimension {
    score: u8,
    weight: u8,
    evidence: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Sbom {
    format: String,
    spec_version: String,
    sha256: String,
    components: Number,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Facts {
    schema: String,
    repository: String,
    commit_sha: String,
    #[serde(rename = "ref")]
    git_ref: String,
    workflow_run_id: String,
    guard_version: String,
    plugin_name: Option<String>,
    plugin_version: Option<String>,
    scan_profile: String,
    score: u8,
    grade: String,
    max_severity: String,
    findings_total: Number,
    check_passed: bool,
    check_errors: Number,
    check_warnings: Number,
    check_codes: Vec<String>,
    runtimes: Vec<Runtime>,
    skills: Number,
    commands: Number,
    agents: Number,
    hooks: bool,
    mcp_servers: Vec<Server>,
    generated_at: String,
    visibility: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    sbom: Option<Sbom>,
    #[serde(skip_serializing_if = "Option::is_none")]
    weighted_score: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    score_dimensions: Option<BTreeMap<String, Dimension>>,
}

fn within(text: &str, max: usize) -> bool {
    !text.is_empty() && text.chars().count() <= max
}

fn optional_within(text: Option<&str>, max: usize) -> bool {
    text.is_none_or(|text| within(text, max))
}

fn hex_text(text: &str, len: usize) -> bool {
    text.len() == len
        && text
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

/// All numeric evidence fields are integers. Preserve CPython's arbitrary
/// precision counts rather than narrowing findings or counts to u64/f64.
fn nonnegative_integer(value: &Number) -> bool {
    value.to_string().bytes().all(|c| c.is_ascii_digit())
}

fn identifier(text: &str) -> bool {
    IDENTIFIER.is_match(text) && !CREDENTIAL.is_match(text)
}

fn public_host(host: &str) -> bool {
    const LOCAL: [&str; 8] = [
        ".local",
        ".localhost",
        ".internal",
        ".lan",
        ".corp",
        ".home",
        ".arpa",
        ".onion",
    ];
    host.len() <= 200
        && host.contains('.')
        && !CREDENTIAL.is_match(host)
        && !LOCAL.iter().any(|suffix| host.ends_with(suffix))
        && host
            .rsplit('.')
            .next()
            .is_some_and(|last| !last.is_empty() && last.bytes().all(|c| c.is_ascii_alphabetic()))
        && host.split('.').all(|label| DNS_LABEL.is_match(label))
}

fn package_program(program: &str) -> bool {
    let lowered = program.to_ascii_lowercase();
    let program = lowered.strip_suffix(".cmd").unwrap_or(&lowered);
    let program = program.strip_suffix(".exe").unwrap_or(program);
    matches!(program, "npx" | "bunx" | "uvx" | "pnpx")
}

impl Server {
    fn valid(&self) -> bool {
        identifier(&self.name)
            && matches!(self.transport.as_str(), "stdio" | "http" | "sse")
            && self.command.as_deref().is_none_or(identifier)
            && self.package.as_deref().is_none_or(|package| {
                within(package, 200)
                    && PACKAGE.is_match(package)
                    && !CREDENTIAL.is_match(package)
                    && self.command.as_deref().is_some_and(package_program)
            })
            && self.host.as_deref().is_none_or(public_host)
            && (if self.transport == "stdio" {
                self.host.is_none()
            } else {
                self.command.is_none() && self.package.is_none()
            })
            && self
                .env_vars
                .iter()
                .all(|name| ENV_NAME.is_match(name) && !CREDENTIAL.is_match(name))
            && self.env_vars.windows(2).all(|pair| pair[0] < pair[1])
    }
}

fn valid_dimensions(dimensions: &BTreeMap<String, Dimension>) -> bool {
    // Shared native public-score registry, not a newly invented weighting.
    let Ok(weights) = crate::scanner_score_dimensions::dimension_weights() else {
        return false;
    };
    dimensions.len() == weights.len()
        && weights.iter().all(|(key, weight)| {
            dimensions.get(key).is_some_and(|row| {
                row.score <= 100 && row.weight == *weight && within(&row.evidence, 64)
            })
        })
}

impl Facts {
    fn valid(&self) -> bool {
        self.schema == SCHEMA
            && REPOSITORY.is_match(&self.repository)
            && hex_text(&self.commit_sha, 40)
            && within(&self.git_ref, 255)
            && within(&self.workflow_run_id, 32)
            && guard_command::local_tool_eligibility::python_digit::python_isdigit(
                &self.workflow_run_id,
            )
            && within(&self.guard_version, 64)
            && optional_within(self.plugin_name.as_deref(), 200)
            && optional_within(self.plugin_version.as_deref(), 100)
            && within(&self.scan_profile, 64)
            && self.score <= 100
            && within(&self.grade, 8)
            && matches!(
                self.max_severity.as_str(),
                "none" | "info" | "low" | "medium" | "high" | "critical"
            )
            && [
                &self.findings_total,
                &self.check_errors,
                &self.check_warnings,
                &self.skills,
                &self.commands,
                &self.agents,
            ]
            .into_iter()
            .all(nonnegative_integer)
            && self.check_codes.iter().all(|code| !code.is_empty())
            && self
                .runtimes
                .iter()
                .all(|runtime| runtime.runtime.chars().count() <= 64)
            && self.mcp_servers.len() <= 50
            && self.mcp_servers.iter().all(Server::valid)
            && UTC_STAMP.is_match(&self.generated_at)
            && chrono::DateTime::parse_from_rfc3339(&self.generated_at).is_ok()
            && matches!(self.visibility.as_str(), "public" | "private")
            && self.weighted_score.is_none_or(|score| score <= 100)
            && self.score_dimensions.as_ref().is_none_or(valid_dimensions)
            && self.sbom.as_ref().is_none_or(|sbom| {
                sbom.format == "CycloneDX"
                    && !sbom.spec_version.is_empty()
                    && hex_text(&sbom.sha256, 64)
                    && nonnegative_integer(&sbom.components)
            })
    }
}

/// Exact Python json.dumps(sort_keys=True, indent=2, ensure_ascii=True).
/// This schema has only JSON integers, booleans, nulls, strings and containers.
/// Use the existing shared CPython string writer; sort keys explicitly, even
/// if the serde_json map's internal ordering changes.
fn pretty(value: &Value, depth: usize, out: &mut Vec<u8>) {
    let indent = |depth: usize, out: &mut Vec<u8>| {
        out.extend(std::iter::repeat_n(b' ', depth * 2));
    };
    match value {
        Value::Object(map) if !map.is_empty() => {
            out.push(b'{');
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            for (index, key) in keys.into_iter().enumerate() {
                if index != 0 {
                    out.push(b',');
                }
                out.push(b'\n');
                indent(depth + 1, out);
                write_json_string(key, out);
                out.extend_from_slice(b": ");
                pretty(&map[key], depth + 1, out);
            }
            out.push(b'\n');
            indent(depth, out);
            out.push(b'}');
        }
        Value::Array(items) if !items.is_empty() => {
            out.push(b'[');
            for (index, item) in items.iter().enumerate() {
                if index != 0 {
                    out.push(b',');
                }
                out.push(b'\n');
                indent(depth + 1, out);
                pretty(item, depth + 1, out);
            }
            out.push(b'\n');
            indent(depth, out);
            out.push(b']');
        }
        Value::String(text) => write_json_string(text, out),
        _ => out.extend_from_slice(value.to_string().as_bytes()),
    }
}

/// Internal launch-coordinate digest for callers that already hold filtered
/// public parts. No runtime operation accepts raw command arguments.
#[cfg(test)]
fn launch_digest(parts: &[&str]) -> Result<String, String> {
    let mut text = Vec::new();
    write_canonical_json(&json!(parts), &mut text).map_err(str::to_owned)?;
    Ok(hex::encode(Sha256::digest(&text)))
}

/// Check the submitted JSON tree before serde's arbitrary-precision number
/// adapter can reinterpret objects or a derived struct can accept sequences.
fn strict_shape(value: &guard_runtime_pyjson::PyVal) -> bool {
    use guard_runtime_pyjson::PyVal;

    fn ordinary_tree(value: &PyVal) -> bool {
        match value {
            PyVal::Float(_) => false,
            PyVal::List(items) => items.iter().all(ordinary_tree),
            PyVal::Dict(entries) => entries
                .iter()
                .all(|(key, child)| key != "$serde_json::private::Number" && ordinary_tree(child)),
            _ => true,
        }
    }

    let object_rows = |key: &str| {
        value
            .get(key)
            .and_then(PyVal::as_list)
            .is_some_and(|items| items.iter().all(|row| row.as_dict().is_some()))
    };
    let optional_object = |key: &str| {
        value
            .get(key)
            .is_none_or(|node| matches!(node, PyVal::Null | PyVal::Dict(_)))
    };
    value.as_dict().is_some()
        && ordinary_tree(value)
        && object_rows("runtimes")
        && object_rows("mcp_servers")
        && optional_object("sbom")
        && optional_object("score_dimensions")
        && value
            .get("score_dimensions")
            .and_then(PyVal::as_dict)
            .is_none_or(|rows| rows.iter().all(|(_, row)| row.as_dict().is_some()))
}

pub(crate) fn compose(bytes: &[u8]) -> Result<Value, String> {
    // Transport/lane sets the existing bounded standalone request and output
    // limits; do not invent a tighter limit here that changes release parity.
    if bytes.len() > guard_contracts::MAX_NATIVE_REQUEST_BYTES {
        return Err(INVALID.into());
    }
    let text = std::str::from_utf8(bytes).map_err(|_| INVALID)?;
    // Reject repeated keys (including dimension rows) and nonfinite constants.
    // The production runner's Py3.12 JSON parser has the same integer digit cap.
    let strict = guard_runtime_pyjson::parse_strict_unique(text, 4300).map_err(|_| INVALID)?;
    if !strict_shape(&strict) {
        return Err(INVALID.into());
    }
    let raw: Value = serde_json::from_slice(bytes).map_err(|_| INVALID)?;
    let mut binding = Vec::new();
    write_canonical_json(&raw, &mut binding).map_err(|_| INVALID)?;
    let request_sha256 = hex::encode(Sha256::digest(&binding));
    let mut facts: Facts = serde_json::from_value(raw).map_err(|_| INVALID)?;
    if !facts.valid() {
        return Err(INVALID.into());
    }
    facts.check_codes.sort();
    facts.check_codes.dedup();
    facts.check_codes.truncate(50);
    // Stable sort preserves duplicate equal runtime names in source order.
    facts
        .runtimes
        .sort_by(|left, right| left.runtime.cmp(&right.runtime));
    // Server order was established by the original raw names before privacy
    // redaction. In particular, two or more withheld names cannot be resorted
    // from their public replacement strings.
    let supported = facts
        .runtimes
        .iter()
        .filter(|runtime| runtime.supported)
        .count();
    let check_passed = facts.check_passed;
    let weighted_score = facts.weighted_score;
    let mut document = serde_json::to_value(facts).map_err(|_| INVALID)?;
    let fields = document.as_object_mut().ok_or(INVALID)?;
    fields.remove("schema");
    fields.insert("schema_version".into(), json!(RELEASE_SCHEMA));
    fields.insert("claim".into(), json!(CLAIM));
    fields.insert("sensitive_content_included".into(), Value::Bool(false));
    let mut body = Vec::new();
    pretty(&document, 0, &mut body);
    body.push(b'\n');
    let digest = hex::encode(Sha256::digest(&body));
    let body = String::from_utf8(body).map_err(|_| INVALID)?;
    let result = json!({
        "schema": "guard.plugin-release-evidence-result.v1",
        "request_sha256": request_sha256,
        "body": body,
        "sha256": digest,
        "check_passed": check_passed,
        "weighted_score": weighted_score,
        "supported_runtimes": supported,
    });
    // Standalone Kit responses use the 16 MiB isolated launcher output limit.
    if serde_json::to_vec(&result).map_err(|_| INVALID)?.len() >= 16 * 1024 * 1024 {
        return Err(INVALID.into());
    }
    Ok(result)
}

#[cfg(test)]
#[path = "plugin_release_evidence_tests.rs"]
mod tests;
