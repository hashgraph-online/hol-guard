//! Offline scanner-report context from the bundled public harness claim contract.
//! This does not inspect the host, change policy, or determine enforcement.
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::sync::OnceLock;

pub(crate) const COMMAND: &str = "scanner-guard-coverage";
pub(crate) const FEATURE: &str = "native-scanner-guard-coverage-v1";
const SCHEMA: &str = "guard.scanner-guard-coverage.v1";
const HARNESS: [&str; 5] = ["claude-code", "codex", "gemini", "kimi", "opencode"];
// Scanner package components can currently declare only these event surfaces.
const SURFACES: [(&str, &[&str]); 4] = [
    (
        "mcp_tool",
        &[
            "mcp",
            "pretooluse",
            "beforemcpexecution",
            "aftermcpexecution",
        ],
    ),
    ("prompt", &["prompt", "userpromptsubmit"]),
    (
        "shell",
        &[
            "shell",
            "bash",
            "terminal",
            "pretooluse",
            "beforeshellexecution",
        ],
    ),
    ("tool_result", &["posttooluse", "after"]),
];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    schema: String,
    harnesses: Vec<Query>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Query {
    harness: u8,
    mask: u8,
}

#[derive(Deserialize)]
struct Contract {
    harness: String,
    event_surfaces: Vec<String>,
    capability_events: Vec<Event>,
}

#[derive(Deserialize)]
struct Document {
    schema: String,
    contracts: Vec<Contract>,
}

#[derive(Deserialize)]
struct Event {
    event: String,
    mode: String,
    claim: Option<ClaimState>,
    #[serde(default)]
    tools: Vec<String>,
    #[serde(default)]
    declared_actions: Vec<String>,
}

#[derive(Deserialize)]
struct ClaimState {
    state: String,
}

#[derive(Serialize, PartialEq, Eq)]
struct Claim<'a> {
    event: &'a str,
    mode: &'a str,
    state: &'a str,
    actions: Vec<&'a str>,
}

#[derive(Serialize)]
struct Surface<'a> {
    surface: &'static str,
    status: &'static str,
    claims: Vec<Claim<'a>>,
}

fn matches(event: &Event, tokens: &[&str]) -> bool {
    let name = event.event.to_lowercase();
    tokens
        .iter()
        .any(|token| *token != "pretooluse" && name.contains(token))
        || event
            .tools
            .iter()
            .map(|tool| tool.to_lowercase())
            .any(|tool| tokens.iter().any(|token| tool.contains(token)))
        || (name == "pretooluse" && event.tools.is_empty() && tokens.contains(&"pretooluse"))
}

fn surface<'a>(contract: &'a Contract, name: &'static str, tokens: &[&str]) -> Surface<'a> {
    let mut claims = Vec::new();
    for event in contract
        .capability_events
        .iter()
        .filter(|event| matches(event, tokens))
    {
        let mut actions: Vec<_> = event.declared_actions.iter().map(String::as_str).collect();
        actions.sort_unstable();
        let claim = Claim {
            event: &event.event,
            mode: &event.mode,
            state: event.claim.as_ref().map_or("unknown", |claim| {
                if claim.state.is_empty() {
                    "unknown"
                } else {
                    &claim.state
                }
            }),
            actions,
        };
        if !claims.contains(&claim) {
            claims.push(claim);
        }
    }
    let status = ["configured", "observe_only", "unsupported"]
        .into_iter()
        .find(|state| claims.iter().any(|claim| claim.state == *state))
        .unwrap_or("unknown");
    Surface {
        surface: name,
        status,
        claims,
    }
}

pub(crate) fn project(request: &[u8]) -> Result<Value, String> {
    if request.len() > 4096 {
        return Err("invalid scanner Guard coverage request".into());
    }
    let query: Request =
        serde_json::from_slice(request).map_err(|_| "invalid scanner Guard coverage request")?;
    if query.schema != SCHEMA || query.harnesses.len() > 64 {
        return Err("invalid scanner Guard coverage request".into());
    }
    Ok(json!({"schema": SCHEMA, "coverage": coverage(&query)?}))
}

fn coverage(query: &Request) -> Result<Vec<Vec<Surface<'static>>>, String> {
    static CONTRACT: OnceLock<Option<Document>> = OnceLock::new();
    let document = CONTRACT
        .get_or_init(|| {
            serde_json::from_str::<Document>(crate::harness_protection_contract::CONTRACT)
                .ok()
                .filter(|value| value.schema == crate::harness_protection_contract::SCHEMA)
        })
        .as_ref()
        .ok_or("invalid bundled scanner Guard coverage contract")?;
    let mut rows = Vec::new();
    for item in &query.harnesses {
        let name = HARNESS
            .get(usize::from(item.harness))
            .ok_or("invalid scanner Guard harness")?;
        if item.mask == 0 || (item.mask >> SURFACES.len()) != 0 {
            return Err("invalid scanner Guard surfaces".into());
        }
        // The Python loader chose the last definition for duplicate contract keys.
        let contract = document
            .contracts
            .iter()
            .rev()
            .find(|contract| contract.harness == *name);
        let coverage = SURFACES
            .iter()
            .enumerate()
            .filter_map(|(index, &(name, tokens))| {
                let contract = contract?;
                (item.mask & (1 << index) != 0
                    && contract.event_surfaces.iter().any(|value| value == name))
                .then(|| surface(contract, name, tokens))
            })
            .collect::<Vec<_>>();
        rows.push(coverage);
    }
    Ok(rows)
}

pub(crate) const REPORT_COMMAND: &str = "scanner-guard-coverage-report";
pub(crate) const REPORT_FEATURE: &str = "native-scanner-guard-coverage-report-v2";
const REPORT_SCHEMA: &str = "guard.scanner-guard-coverage-report.v2";
const BRIDGE_SCHEMA: &str = "guard-coverage-bridge.v1";
const MATRIX: &str =
    "https://github.com/hashgraph-online/hol-guard/blob/main/docs/guard/harness-claims.md";
const INSTALL: &str =
    "https://github.com/hashgraph-online/hol-guard/blob/main/docs/guard/get-started.md";
const DISPLAY: [&str; 5] = [
    "Claude Code",
    "Codex",
    "Gemini CLI",
    "Kimi Code",
    "OpenCode",
];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReportRequest {
    schema: String,
    harnesses: Vec<Query>,
    detected: u8,
    hostless: bool,
}

pub(crate) fn project_report(request: &[u8]) -> Result<Value, String> {
    if request.len() > 4096 {
        return Err("invalid scanner Guard coverage report request".into());
    }
    let query: ReportRequest = serde_json::from_slice(request)
        .map_err(|_| "invalid scanner Guard coverage report request")?;
    if query.schema != REPORT_SCHEMA
        || query.harnesses.len() > 64
        || (query.detected >> SURFACES.len()) != 0
        || query
            .harnesses
            .iter()
            .any(|h| h.mask & !query.detected != 0)
    {
        return Err("invalid scanner Guard coverage report request".into());
    }
    let request = Request {
        schema: SCHEMA.to_owned(),
        harnesses: query.harnesses,
    };
    let rows = coverage(&request)?;
    let detected: Vec<_> = SURFACES
        .iter()
        .enumerate()
        .filter_map(|(i, (name, _))| (query.detected & (1 << i) != 0).then_some(*name))
        .collect();
    let harnesses: Vec<_> = request
        .harnesses
        .iter()
        .zip(rows)
        .filter(|(_, rows)| !rows.is_empty())
        .collect();
    if detected.is_empty() || (harnesses.is_empty() && !query.hostless) {
        return Ok(json!({"schema": REPORT_SCHEMA, "report": null}));
    }
    let mut boundary = "This is a static mapping from scanned package surfaces to Guard's declared coverage. It does not prove that Guard is installed, that the host version is supported, or that a live action was blocked.".to_owned();
    if query.hostless {
        boundary.push_str(" For a standalone MCP server, Agent Skill, or portable plugin, check the coverage matrix for the host that loads it.");
    }
    let names = detected.join(", ");
    let mut markdown = vec![
        "## Guard coverage context".into(),
        "".into(),
        format!("Detected runtime surfaces: **{names}**"),
        "".into(),
        boundary.clone(),
        "".into(),
    ];
    let mut text = vec![
        "Guard coverage context:".into(),
        format!("  Detected runtime surfaces: {names}"),
        format!("  {boundary}"),
    ];
    let mut bridge_harnesses = Vec::new();
    for (item, rows) in harnesses {
        let index = usize::from(item.harness);
        let display = DISPLAY[index];
        markdown.push(format!("- **{display}**"));
        for row in &rows {
            let mut claim_text = row
                .claims
                .iter()
                .map(|c| {
                    let actions = if c.actions.is_empty() {
                        "no actions listed".to_owned()
                    } else {
                        c.actions.join(", ")
                    };
                    format!("{} ({}; {actions})", c.event, c.mode)
                })
                .collect::<Vec<_>>()
                .join("; ");
            if claim_text.is_empty() {
                claim_text.push_str("no matching event claim");
            }
            markdown.push(format!(
                "  - `{}`: **{}** via {claim_text}",
                row.surface, row.status
            ));
            text.push(format!(
                "  - {display} / {}: {} via {claim_text}",
                row.surface, row.status
            ));
        }
        bridge_harnesses.push(json!({
            "harness": HARNESS[index], "displayName": display, "coverage": rows,
            "coverageUrl": MATRIX, "installUrl": INSTALL,
        }));
    }
    markdown.extend([
        format!("- [View the Guard coverage matrix]({MATRIX})"),
        format!("- [Install Guard locally]({INSTALL})"),
    ]);
    text.extend([
        format!("  Coverage matrix: {MATRIX}"),
        format!("  Install Guard locally: {INSTALL}"),
        "".into(),
    ]);
    let bridge = json!({
        "schemaVersion": BRIDGE_SCHEMA, "detectedSurfaces": detected,
        "harnesses": bridge_harnesses, "boundary": boundary,
        "coverageUrl": MATRIX, "installUrl": INSTALL,
    });
    Ok(
        json!({"schema": REPORT_SCHEMA, "report": {"bridge": bridge, "markdown": markdown, "text": text}}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn complete_report_preserves_hostless_copy_and_output_shapes() {
        let output = project_report(br#"{"schema":"guard.scanner-guard-coverage-report.v2","harnesses":[],"detected":1,"hostless":true}"#).unwrap();
        let report = &output["report"];
        assert_eq!(report["bridge"]["detectedSurfaces"], json!(["mcp_tool"]));
        assert_eq!(report["bridge"]["harnesses"], json!([]));
        assert!(report["bridge"]["boundary"]
            .as_str()
            .unwrap()
            .ends_with("check the coverage matrix for the host that loads it."));
        assert_eq!(
            report["markdown"][2],
            "Detected runtime surfaces: **mcp_tool**"
        );
        assert_eq!(report["text"][1], "  Detected runtime surfaces: mcp_tool");
        assert!(project_report(br#"{"schema":"guard.scanner-guard-coverage-report.v2","harnesses":[{"harness":1,"mask":2}],"detected":1,"hostless":false}"#).is_err());
    }

    // The wheel's hostless/older-runtime compatibility data is generated from
    // this projection. If the bundled contract changes, regenerate the table
    // with scripts/generate_harness_claims.py.
    #[test]
    fn packaged_coverage_table_matches_native_projection() {
        use sha2::{Digest, Sha256};

        let request = json!({
            "schema": SCHEMA,
            "harnesses": (0..HARNESS.len())
                .map(|harness| json!({"harness": harness, "mask": 15}))
                .collect::<Vec<_>>()
        });
        let response = project(&serde_json::to_vec(&request).unwrap()).unwrap();
        let rows = response["coverage"].as_array().unwrap();
        let coverage: serde_json::Map<String, Value> = HARNESS
            .iter()
            .zip(rows)
            .map(|(harness, row)| ((*harness).to_owned(), row.clone()))
            .collect();
        let contract_sha256 = format!(
            "{:x}",
            Sha256::digest(
                crate::harness_protection_contract::CONTRACT
                    .replace("\r\n", "\n")
                    .as_bytes()
            )
        );
        let generated = json!({
            "schema": "guard.scanner-guard-coverage-table.v1",
            "contract_sha256": contract_sha256,
            "coverage": coverage,
        });
        let packaged: Value = serde_json::from_str(include_str!(
            "../../../../src/codex_plugin_scanner/guard/contracts/scanner-guard-coverage-table.v1.json"
        ))
        .unwrap();
        assert_eq!(packaged, generated);
    }

    #[test]
    fn pretooluse_claims_respect_tool_filters() {
        let event = |tools: Vec<String>| Event {
            event: "PreToolUse".into(),
            mode: "blocking".into(),
            tools,
            claim: None,
            declared_actions: Vec::new(),
        };
        let filtered = event(vec!["Write".into(), "Edit".into(), "MultiEdit".into()]);
        let unfiltered = event(Vec::new());
        assert!(!matches(&filtered, SURFACES[0].1));
        assert!(!matches(&unfiltered, SURFACES[1].1));
        assert!(matches(&unfiltered, SURFACES[0].1));
    }

    #[test]
    fn static_claim_order_and_missing_surfaces() {
        let value = project(br#"{"schema":"guard.scanner-guard-coverage.v1","harnesses":[{"harness":1,"mask":10},{"harness":2,"mask":2}]}"#).unwrap();
        let rows = &value["coverage"];
        assert_eq!(rows[0][0]["surface"], "prompt");
        assert_eq!(rows[0][0]["status"], "configured");
        assert_eq!(rows[0][0]["claims"][0]["event"], "UserPromptSubmit");
        assert_eq!(rows[0][1]["surface"], "tool_result");
        assert_eq!(rows[1], json!([]));
    }

    #[test]
    fn rejects_unknown_fields_and_non_contract_masks() {
        for request in [
            br#"{"schema":"guard.scanner-guard-coverage.v1","harnesses":[{"harness":1,"mask":16}]}"#.as_slice(),
            br#"{"schema":"guard.scanner-guard-coverage.v1","harnesses":[{"harness":9,"mask":2}]}"#,
            br#"{"schema":"guard.scanner-guard-coverage.v1","harnesses":[],"folder":"/example"}"#,
        ] {
            assert!(project(request).is_err());
        }
    }
}
