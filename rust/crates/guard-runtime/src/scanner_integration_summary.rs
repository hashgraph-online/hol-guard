//! Presentation decisions for already-computed optional scanner integration facts.
//! Dynamic messages, package labels, and analyzer names are not part of this operation.

use serde::{Deserialize, Serialize};

pub(crate) const COMMAND: &str = "scanner-integration-summary";
pub(crate) const FEATURE: &str = "native-scanner-integration-summary-v1";
const SCHEMA: &str = "guard.scanner-integration-summary.v1";
const INVALID: &str = "scanner_integration_summary_invalid";
const MAX_WIRE: usize = 4096;

#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
enum Kind {
    Skill,
    Mcp,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
enum Status {
    Enabled,
    Skipped,
    Unavailable,
    Failed,
    TimedOut,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    schema: String,
    integrations: Vec<Input>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    kind: Kind,
    state: State,
}

#[derive(Deserialize)]
#[serde(tag = "source", rename_all = "snake_case", deny_unknown_fields)]
enum State {
    Skipped {
        absent_target: bool,
    },
    Absent {},
    Summary {
        status: Status,
        scanned: i64,
        skipped_inputs: bool,
        findings: u64,
        analyzers: bool,
        analyzer_gaps: bool,
    },
}

#[derive(Clone, Copy, Debug, Serialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
enum Message {
    Skip,
    ContextUnavailable,
    Summary,
}

#[derive(Debug, Serialize, Eq, PartialEq)]
#[serde(tag = "field", content = "value", rename_all = "snake_case")]
enum Metadata {
    Applicability,
    Policy,
    ScanMode,
    TargetsScanned(String),
    InputCoverage(Coverage),
    Analyzers,
    AnalyzerGaps,
}

#[derive(Debug, Serialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
enum Coverage {
    Skipped,
    Incomplete,
}

#[derive(Serialize)]
struct Row {
    kind: Kind,
    status: Status,
    message: Message,
    findings: u64,
    metadata: Vec<Metadata>,
}

#[derive(Serialize)]
pub(crate) struct Reply {
    schema: &'static str,
    integrations: Vec<Row>,
}

fn project_row(input: Input) -> Row {
    let mut metadata = Vec::new();
    let (message, status, findings) = match input.state {
        State::Skipped { absent_target } => {
            if absent_target {
                metadata.push(Metadata::Applicability);
            }
            (Message::Skip, Status::Skipped, 0)
        }
        State::Absent {} => (Message::ContextUnavailable, Status::Skipped, 0),
        State::Summary {
            status,
            scanned,
            skipped_inputs,
            findings,
            analyzers,
            analyzer_gaps,
        } => {
            match input.kind {
                Kind::Skill => {
                    metadata.push(Metadata::Policy);
                    if status == Status::Enabled {
                        if skipped_inputs {
                            metadata.push(Metadata::InputCoverage(Coverage::Skipped));
                        } else if scanned <= 0 {
                            metadata.push(Metadata::InputCoverage(Coverage::Incomplete));
                        }
                    }
                }
                Kind::Mcp => {
                    metadata.push(Metadata::ScanMode);
                    metadata.push(Metadata::TargetsScanned(scanned.to_string()));
                    if skipped_inputs {
                        metadata.push(Metadata::InputCoverage(Coverage::Skipped));
                    }
                }
            }
            if analyzers {
                metadata.push(Metadata::Analyzers);
            }
            if analyzer_gaps {
                metadata.push(Metadata::AnalyzerGaps);
            }
            (Message::Summary, status, findings)
        }
    };
    Row {
        kind: input.kind,
        status,
        message,
        findings,
        metadata,
    }
}

pub(crate) fn project(bytes: &[u8]) -> Result<Reply, String> {
    if bytes.len() > MAX_WIRE {
        return Err(INVALID.into());
    }
    let request: Request = serde_json::from_slice(bytes).map_err(|_| INVALID.to_owned())?;
    if request.schema != SCHEMA
        || !matches!(
            request.integrations.as_slice(),
            [_] | [
                Input {
                    kind: Kind::Skill,
                    ..
                },
                Input {
                    kind: Kind::Mcp,
                    ..
                }
            ]
        )
    {
        return Err(INVALID.into());
    }
    Ok(Reply {
        schema: SCHEMA,
        integrations: request.integrations.into_iter().map(project_row).collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn projects_coverage_and_metadata_in_public_order() {
        let value = json!({
            "schema": SCHEMA,
            "integrations": [
                {"kind":"skill","state":{"source":"summary","status":"enabled","scanned":0,"skipped_inputs":false,"findings":5,"analyzers":true,"analyzer_gaps":false}},
                {"kind":"mcp","state":{"source":"summary","status":"failed","scanned":2,"skipped_inputs":true,"findings":1,"analyzers":false,"analyzer_gaps":true}}
            ]
        });
        let results = project(&serde_json::to_vec(&value).unwrap())
            .unwrap()
            .integrations;
        assert_eq!(results[0].findings, 5);
        assert_eq!(
            results[0].metadata,
            vec![
                Metadata::Policy,
                Metadata::InputCoverage(Coverage::Incomplete),
                Metadata::Analyzers
            ]
        );
        assert_eq!(results[1].status, Status::Failed);
        assert_eq!(
            results[1].metadata,
            vec![
                Metadata::ScanMode,
                Metadata::TargetsScanned("2".to_owned()),
                Metadata::InputCoverage(Coverage::Skipped),
                Metadata::AnalyzerGaps
            ]
        );
    }

    #[test]
    fn rejects_repeated_kinds_and_raw_diagnostics() {
        let value = json!({
            "schema": SCHEMA, "integrations": [{"kind":"skill","state":{"source":"absent","raw":"local-text"}}]
        });
        assert!(project(&serde_json::to_vec(&value).unwrap()).is_err());
        let repeated = json!({
            "schema": SCHEMA, "integrations": [{"kind":"skill","state":{"source":"absent"}},{"kind":"skill","state":{"source":"absent"}}]
        });
        assert!(project(&serde_json::to_vec(&repeated).unwrap()).is_err());
    }
}
