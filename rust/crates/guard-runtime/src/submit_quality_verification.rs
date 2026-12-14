//! Portable verifier summaries for quality artifacts, without local transcripts.

use std::{collections::BTreeMap, sync::LazyLock};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub(crate) const FEATURE: &str = "native-submit-quality-verification-v1";
pub(crate) const COMMAND: &str = "submit-quality-verification";
const SCHEMA: &str = "guard.submit-quality-verification.v1";
const INVALID: &str = "submit_quality_verification_invalid";
const MAX_WIRE: usize = 256 * 1024;
const MAX_ROWS: usize = 2048;

const PUBLIC_CHECK_NAMES: &[&str] = &[
    ".app.json parses",
    ".app.json shape",
    ".mcp.json optional",
    ".mcp.json parses",
    ".mcp.json shape",
    "apps optional",
    "apps registry",
    "asset size",
    "assets optional",
    "authorization server metadata",
    "bundle patch path",
    "capability enumeration",
    "Cordis apply(ctx) export",
    "discovery simulation",
    "dsh.bundle declaration",
    "interface assets",
    "interface metadata",
    "marketplace manifest parses",
    "marketplace manifest shape",
    "marketplace name",
    "marketplace optional",
    "mcp config",
    "package.json metadata",
    "plugin.json exists",
    "plugin.json parses",
    "plugin.json shape",
    "plugins listed",
    "policy metadata",
    "remote auth",
    "remote auth metadata",
    "remote destination",
    "remote list",
    "remote reachability",
    "required fields",
    "server registry",
    "skill frontmatter",
    "skill manifests",
    "skill references",
    "skills directory",
    "skills optional",
];
const PUBLIC_STDIO_CHECKS: &[&str] = &[
    "stdio discovery",
    "stdio execution",
    "stdio initialize",
    "stdio launch",
    "stdio protocol",
    "stdio side effects",
];

fn label_digest(label: &str) -> String {
    format!("{:x}", Sha256::digest(label.as_bytes()))
}

fn label_map(labels: &'static [&str]) -> BTreeMap<String, &'static str> {
    labels
        .iter()
        .map(|label| (label_digest(label), *label))
        .collect()
}

static PUBLIC_NAMES: LazyLock<BTreeMap<String, &'static str>> =
    LazyLock::new(|| label_map(PUBLIC_CHECK_NAMES));
static PUBLIC_STDIO: LazyLock<BTreeMap<String, &'static str>> =
    LazyLock::new(|| label_map(PUBLIC_STDIO_CHECKS));
static PUBLIC_TRANSPORTS: LazyLock<BTreeMap<String, &'static str>> =
    LazyLock::new(|| label_map(&["stdio", "streamable-http"]));

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    schema: String,
    verify_pass: bool,
    cases: Vec<Case>,
    traces: Vec<Trace>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Case {
    component: String,
    classification: String,
    name_digest: String,
    has_suffix: bool,
    passed: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Trace {
    component: String,
    transport_digest: Option<String>,
    returncode: Option<i64>,
    timed_out: bool,
}

#[derive(Serialize)]
pub(crate) struct Reply {
    schema: &'static str,
    verification: Verification,
}

#[derive(Serialize)]
struct Verification {
    verify_pass: bool,
    workspace: &'static str,
    cases: Vec<PublicCase>,
    traces: Vec<PublicTrace>,
}

#[derive(Serialize)]
struct PublicCase {
    component: String,
    name: String,
    passed: bool,
    message: &'static str,
    classification: String,
}

#[derive(Serialize)]
struct PublicTrace {
    component: String,
    transport: Option<&'static str>,
    returncode: Option<i64>,
    timed_out: bool,
}

impl From<Case> for PublicCase {
    fn from(case: Case) -> Self {
        let labels = if case.has_suffix {
            &*PUBLIC_STDIO
        } else {
            &*PUBLIC_NAMES
        };
        let name = labels.get(&case.name_digest).map_or_else(
            || format!("{} {}", case.component, case.classification),
            |label| (*label).to_owned(),
        );
        Self {
            component: case.component,
            name,
            passed: case.passed,
            message: "",
            classification: case.classification,
        }
    }
}

impl From<Trace> for PublicTrace {
    fn from(trace: Trace) -> Self {
        Self {
            component: trace.component,
            transport: trace
                .transport_digest
                .as_ref()
                .and_then(|digest| PUBLIC_TRANSPORTS.get(digest))
                .copied(),
            returncode: trace.returncode,
            timed_out: trace.timed_out,
        }
    }
}

pub(crate) fn project(input: &[u8]) -> Result<Reply, String> {
    if input.len() > MAX_WIRE {
        return Err(INVALID.into());
    }
    let request: Request = serde_json::from_slice(input).map_err(|_| INVALID.to_owned())?;
    if request.schema != SCHEMA || request.cases.len() + request.traces.len() > MAX_ROWS {
        return Err(INVALID.into());
    }
    Ok(Reply {
        schema: SCHEMA,
        verification: Verification {
            verify_pass: request.verify_pass,
            workspace: ".",
            cases: request.cases.into_iter().map(PublicCase::from).collect(),
            traces: request.traces.into_iter().map(PublicTrace::from).collect(),
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, to_vec};

    #[test]
    fn projects_only_public_names_and_transports_in_order() {
        let request = json!({
            "schema": SCHEMA,
            "verify_pass": false,
            "cases": [
                {"component": "demo", "classification": "schema", "name_digest": label_digest("remote list"), "has_suffix": false, "passed": true},
                {"component": "demo", "classification": "schema", "name_digest": label_digest("remote list"), "has_suffix": true, "passed": false},
                {"component": "demo", "classification": "schema", "name_digest": label_digest("stdio launch"), "has_suffix": true, "passed": false},
                {"component": "demo", "classification": "schema", "name_digest": label_digest("stdio launch"), "has_suffix": false, "passed": false}
            ],
            "traces": [
                {"component": "demo", "transport_digest": label_digest("custom"), "returncode": null, "timed_out": true},
                {"component": "demo", "transport_digest": label_digest("stdio"), "returncode": -9, "timed_out": false}
            ]
        });
        let reply = project(&to_vec(&request).unwrap()).unwrap().verification;
        assert!(!reply.verify_pass);
        assert_eq!(reply.workspace, ".");
        assert_eq!(
            reply
                .cases
                .iter()
                .map(|case| case.name.as_str())
                .collect::<Vec<_>>(),
            ["remote list", "demo schema", "stdio launch", "demo schema"]
        );
        assert!(reply.cases.iter().all(|case| case.message.is_empty()));
        assert_eq!(reply.traces[0].transport, None);
        assert_eq!(reply.traces[0].returncode, None);
        assert_eq!(reply.traces[1].transport, Some("stdio"));
        assert_eq!(reply.traces[1].returncode, Some(-9));
    }

    #[test]
    fn rejects_oversized_and_unexpected_input() {
        assert!(project(&vec![0; MAX_WIRE + 1]).is_err());
        let request = json!({
            "schema": SCHEMA, "verify_pass": true, "cases": [], "traces": [], "workspace": "."
        });
        assert!(project(&to_vec(&request).unwrap()).is_err());
    }
}
