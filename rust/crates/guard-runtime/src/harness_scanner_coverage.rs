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
    for item in query.harnesses {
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
    Ok(json!({"schema": SCHEMA, "coverage": rows}))
}

#[cfg(test)]
mod tests {
    use super::*;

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
