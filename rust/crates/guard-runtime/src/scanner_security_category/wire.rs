//! Request-bound, offline static scanner. File opening remains with the host.
use super::{
    approval_context, credential_name,
    python_engine::{self, Function, Node},
    python_locals::{local_names, LocalNode},
    secret_scan, shell_reads,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
pub(crate) const FEATURE: &str = "native-scanner-security-category-v1";
pub(crate) const COMMAND: &str = "scanner-security-category";
pub(crate) const MAX_WIRE: usize = 6 * 1024 * 1024;
const BATCH_SCHEMA: &str = "guard.scanner-security-batch.v1";
const MAX_BATCH: usize = 64;
const MAX_MATCHES: usize = 10_000;
const BATCH_RESULT_LIMIT: usize = 2 * 1024 * 1024;
const SCHEMA: &str = "guard.scanner-security-category.v1";
const INVALID: &str = "invalid scanner security category request";
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FunctionWire {
    positional_only: Vec<String>,
    regular: Vec<String>,
    keyword_only: Vec<String>,
    used: BTreeSet<String>,
    parameters: Vec<String>,
    local_tree: Vec<LocalNode>,
    body: Vec<Node>,
}
#[derive(Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
enum PythonFacts {
    NotApplicable,
    SizeLimit,
    ParseOrFactLimit,
    Parsed {
        root: Node,
        functions: BTreeMap<String, FunctionWire>,
    },
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Workflow {
    text: String,
    script_line_starts: Vec<usize>,
    file_line_starts: Vec<usize>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    schema: String,
    source_base64: String,
    source_sha256: String,
    path_parts: Vec<String>,
    suffix: String,
    stem: String,
    declared: bool,
    max_matches: usize,
    python: PythonFacts,
    python_symbolic: Vec<(usize, usize)>,
    lexical_text_spans: Option<Vec<(usize, usize)>>,
    tsx_code_limit: Option<usize>,
    workflow: Vec<Workflow>,
}
fn sha(v: &[u8]) -> String {
    format!("{:x}", Sha256::digest(v))
}
fn spans_valid(spans: &[(usize, usize)], n: usize, allow_empty: bool) -> bool {
    spans.len() <= 65_536
        && spans
            .iter()
            .all(|(a, b)| (a < b || allow_empty && a == b) && *b <= n)
        && spans.windows(2).all(|p| p[0] <= p[1])
}
fn project_file(raw: &[u8]) -> Result<Value, String> {
    if raw.len() > MAX_WIRE {
        return Err(INVALID.into());
    }
    let request: Request = serde_json::from_slice(raw).map_err(|_| INVALID)?;
    if request.schema != SCHEMA
        || request.source_base64.len() > 22_369_624
        || request.path_parts.is_empty()
        || request.path_parts.len() > 256
        || request.workflow.len() > 4096
        || request.max_matches > MAX_MATCHES
    {
        return Err(INVALID.into());
    }
    let bytes = STANDARD
        .decode(&request.source_base64)
        .map_err(|_| INVALID)?;
    if bytes.len() > 16 * 1024 * 1024 || sha(&bytes) != request.source_sha256 {
        return Err(INVALID.into());
    }
    let text = std::str::from_utf8(&bytes).map_err(|_| INVALID)?;
    let n = text.chars().count();
    if !spans_valid(&request.python_symbolic, n, false)
        || request
            .lexical_text_spans
            .as_ref()
            .is_some_and(|s| !spans_valid(s, n, true))
        || request.tsx_code_limit.is_some_and(|v| v > n)
    {
        return Err(INVALID.into());
    }
    let parts = request
        .path_parts
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>();
    let suffix = request.suffix.as_str();
    let sources = request
        .workflow
        .iter()
        .map(|w| shell_reads::WorkflowSource {
            text: &w.text,
            script_line_starts: &w.script_line_starts,
            file_line_starts: &w.file_line_starts,
        })
        .collect::<Vec<_>>();
    let shell = shell_reads::all_reads(text, suffix, &sources).ok_or(INVALID)?;
    let mut shell_spans = shell.iter().map(|r| (r.start, r.end)).collect::<Vec<_>>();
    shell_spans.sort_unstable();
    let applicable = matches!(suffix.to_lowercase().as_str(), ".py" | ".pyw")
        && (text.contains("getenv") || text.contains("environ"));
    let (python_state, python_lines, incomplete) = match request.python {
        PythonFacts::NotApplicable if !applicable => ("not_applicable", BTreeSet::new(), false),
        PythonFacts::SizeLimit if applicable && n > 128 * 1024 => {
            ("size_limit", BTreeSet::new(), true)
        }
        PythonFacts::ParseOrFactLimit if applicable && n <= 128 * 1024 => {
            ("parse_or_fact_limit", BTreeSet::new(), true)
        }
        PythonFacts::Parsed { root, functions }
            if applicable && n <= 128 * 1024 && functions.len() <= 65_536 =>
        {
            let f = functions
                .into_iter()
                .map(|(raw_id, x)| {
                    let id = raw_id.parse::<usize>().map_err(|_| INVALID)?;
                    if id == 0 || id.to_string() != raw_id {
                        return Err(INVALID);
                    }
                    Ok((
                        id,
                        Function {
                            positional_only: x.positional_only,
                            regular: x.regular,
                            keyword_only: x.keyword_only,
                            used: x.used,
                            locals: local_names(x.parameters, &x.local_tree),
                            body: x.body,
                        },
                    ))
                })
                .collect::<Result<BTreeMap<_, _>, &str>>()?;
            let r =
                python_engine::analyze(&root, &f, |s| credential_name::credential_name(s, false));
            if r.lines.iter().any(|i| *i == 0 || *i > n + 1) {
                return Err(INVALID.into());
            }
            ("parsed", r.lines, r.incomplete)
        }
        _ => return Err(INVALID.into()),
    };
    let shell_count = shell.len();
    let runtime_count = shell_count
        .saturating_add(python_lines.len())
        .saturating_add(usize::from(incomplete));
    let literal = if runtime_count > request.max_matches {
        None
    } else {
        secret_scan::scan(
            text,
            &secret_scan::Facts {
                parts: &parts,
                suffix,
                python: &request.python_symbolic,
                shell: &shell_spans,
                lexical_text_spans: request.lexical_text_spans.as_deref(),
                tsx_code_limit: request.tsx_code_limit,
            },
            request.max_matches,
        )
    };
    let approval = approval_context::scan_risky_default(
        &approval_context::Surface {
            suffix,
            filename: parts.last().copied().ok_or(INVALID)?,
            stem: &request.stem,
            directories: &parts[..parts.len() - 1],
            declared: request.declared,
        },
        text,
    )
    .ok_or(INVALID)?;
    let offsets = text
        .chars()
        .enumerate()
        .filter_map(|(i, c)| (c == '\n').then_some(i))
        .collect::<Vec<_>>();
    let runtime_budget = runtime_count > request.max_matches;
    let shell_findings = shell
        .into_iter()
        .filter(|_| !runtime_budget)
        .filter(|r| r.credential)
        .map(|r| json!({"kind":r.kind,"line":offsets.partition_point(|i|*i<r.start)+1}))
        .collect::<Vec<_>>();
    let python_lines = if runtime_budget {
        BTreeSet::new()
    } else {
        python_lines
    };
    Ok(
        json!({"schema":SCHEMA,"request_sha256":sha(raw),"body":{"literal":literal.flatten(),"literal_budget":literal.is_none()&&runtime_count<=request.max_matches,"runtime_budget":runtime_count>request.max_matches,"shell_findings":shell_findings,"python_state":python_state,"python_lines":python_lines,"python_incomplete":incomplete,"approval":approval}}),
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Batch {
    schema: String,
    requests: Vec<String>,
}

pub(crate) fn project(raw: &[u8]) -> Result<Value, String> {
    if raw.len() > MAX_WIRE {
        return Err(INVALID.into());
    }
    // The same exact request bytes are hashed in single and batched mode.
    // A malformed or truncated batch refuses, never replays a subset.
    let value: Value = serde_json::from_slice(raw).map_err(|_| INVALID)?;
    if value.get("schema").and_then(Value::as_str) != Some(BATCH_SCHEMA) {
        return project_file(raw);
    }
    let batch: Batch = serde_json::from_slice(raw).map_err(|_| INVALID)?;
    if batch.schema != BATCH_SCHEMA || batch.requests.is_empty() || batch.requests.len() > MAX_BATCH
    {
        return Err(INVALID.into());
    }
    let mut results = Vec::with_capacity(batch.requests.len());
    let mut response_bytes = 256usize;
    for request in batch.requests {
        if !request.is_ascii() {
            return Err(INVALID.into());
        }
        let answer = project_file(request.as_bytes())?;
        response_bytes = response_bytes
            .checked_add(serde_json::to_vec(&answer).map_err(|_| INVALID)?.len() + 1)
            .ok_or(INVALID)?;
        if response_bytes > BATCH_RESULT_LIMIT {
            return Err(INVALID.into());
        }
        results.push(answer);
    }
    Ok(json!({"schema":BATCH_SCHEMA,"request_sha256":sha(raw),"results":results}))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture(source: &str, suffix: &str) -> String {
        serde_json::to_string(&json!({
            "schema": SCHEMA, "source_base64": STANDARD.encode(source),
            "source_sha256": sha(source.as_bytes()), "path_parts": ["fixture.txt"],
            "suffix": suffix, "stem": "fixture", "declared": false, "max_matches": MAX_MATCHES,
            "python": {"state":"not_applicable"}, "python_symbolic": [],
            "lexical_text_spans": null, "tsx_code_limit": null, "workflow": []
        }))
        .unwrap()
    }
    #[test]
    fn batch_binds_exact_inner_requests_and_never_returns_source_values() {
        let first = fixture("token=\"synthetic-unlisted-value\"\n", ".txt");
        let second = fixture("safe fixture\n", ".txt");
        let wire =
            serde_json::to_vec(&json!({"schema":BATCH_SCHEMA,"requests":[first,second]})).unwrap();
        let response = project(&wire).unwrap();
        assert_eq!(response["request_sha256"], sha(&wire));
        assert_eq!(
            response["results"][0]["request_sha256"],
            sha(first.as_bytes())
        );
        assert_eq!(
            response["results"][1]["request_sha256"],
            sha(second.as_bytes())
        );
        assert_eq!(response["results"][0]["body"]["literal"], 1);
        assert!(response["results"][1]["body"]["literal"].is_null());
        assert!(!response.to_string().contains("synthetic-unlisted-value"));
    }
    #[test]
    fn lower_host_budget_blocks_incomplete_results_without_raising_native_limit() {
        let source = "token=\"your-api-token\"\n".repeat(4);
        let mut request: Value = serde_json::from_str(&fixture(&source, ".md")).unwrap();
        request["path_parts"] = json!(["README.md"]);
        request["max_matches"] = json!(2);
        let reply = project(request.to_string().as_bytes()).unwrap();
        assert_eq!(reply["body"]["literal_budget"], true);
        assert!(reply["body"]["literal"].is_null());
        let source = "TOKEN=\"$(printenv TOKEN)\"\nPASSWORD=\"$(printenv PASSWORD)\"\n";
        let mut request: Value = serde_json::from_str(&fixture(source, ".sh")).unwrap();
        request["max_matches"] = json!(1);
        let reply = project(request.to_string().as_bytes()).unwrap();
        assert_eq!(reply["body"]["runtime_budget"], true);
        assert!(reply["body"]["shell_findings"]
            .as_array()
            .unwrap()
            .is_empty());
        request["max_matches"] = json!(MAX_MATCHES + 1);
        assert!(project(request.to_string().as_bytes()).is_err());
    }
    #[test]
    fn parsed_function_ids_and_empty_quoted_text_are_accepted() {
        let source = "import os\ndef read():\n    return os.getenv('FIXTURE_TOKEN')\nread()\n";
        let mut request: Value = serde_json::from_str(&fixture(source, ".py")).unwrap();
        request["path_parts"] = json!(["fixture.py"]);
        request["python"] = json!({
            "state": "parsed",
            "root": {"Sequence": [
                {"Import": ["os", ["os"]]},
                {"Definition": {"id": 1, "name": "read", "header": []}},
                {"Call": {"name": "read", "positional": [], "keywords": []}}
            ]},
            "functions": {"1": {
                "positional_only": [], "regular": [], "keyword_only": [],
                "used": ["os"], "parameters": [], "local_tree": [],
                "body": [{"Access": {"candidate": {"Call": {
                    "function": {"Attribute": [{"Name": "os"}, "getenv"]},
                    "arguments": [[3, {"Text": "FIXTURE_TOKEN"}]], "keywords": []
                }}, "children": []}}]
            }}
        });
        let reply = project(request.to_string().as_bytes()).unwrap();
        assert_eq!(reply["body"]["python_lines"], json!([3]));
        assert_eq!(reply["body"]["python_incomplete"], false);
        let function = request["python"]["functions"]["1"].clone();
        request["python"]["functions"] = json!({"01": function});
        assert!(project(request.to_string().as_bytes()).is_err());

        let mut request: Value =
            serde_json::from_str(&fixture("const label = \"\";", ".ts")).unwrap();
        request["path_parts"] = json!(["fixture.ts"]);
        request["lexical_text_spans"] = json!([[15, 15]]);
        let reply = project(request.to_string().as_bytes()).unwrap();
        assert!(reply["body"]["literal"].is_null());
        request["lexical_text_spans"] = json!([[16, 15]]);
        assert!(project(request.to_string().as_bytes()).is_err());
    }

    #[test]
    fn malformed_batch_or_source_binding_refuses_entire_projection() {
        let value = fixture("fixture\n", ".txt");
        let mut bad: Value = serde_json::from_str(&value).unwrap();
        bad["source_sha256"] = json!("0".repeat(64));
        for requests in [
            vec![],
            vec![value.clone(), bad.to_string()],
            vec![value.clone(); 65],
        ] {
            let request =
                serde_json::to_vec(&json!({"schema":BATCH_SCHEMA,"requests":requests})).unwrap();
            assert!(project(&request).is_err());
        }
        let invalid =
            br#"{"schema":"guard.scanner-security-batch.v1","requests":[],"requests":[]}"#;
        assert!(project(invalid).is_err());
    }
}
