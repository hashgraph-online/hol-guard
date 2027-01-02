//! Request-bound, offline static scanner. File opening remains with the host.
use super::{
    approval_context, credential_name,
    python_arguments::UsedNames,
    python_engine::{self, Function, Node},
    python_locals::{local_names, LocalNode},
    secret_scan, shell_reads,
    unicode_profile::{self, Profile},
};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};
pub(crate) const FEATURE: &str = "native-scanner-security-category-v1";
pub(crate) const COMMAND: &str = "scanner-security-category";
pub(crate) const COMPLETE_FEATURE: &str = "native-scanner-security-complete-v2";
pub(crate) const LARGE_COMMAND: &str = "scanner-security-file";
pub(crate) const MAX_WIRE: usize = 6 * 1024 * 1024;
pub(crate) const MAX_SINGLE_WIRE: usize = 32 * 1024 * 1024;
const BATCH_SCHEMA: &str = "guard.scanner-security-batch.v1";
const MAX_BATCH: usize = 64;
const MAX_MATCHES: usize = 10_000;
const BATCH_RESULT_LIMIT: usize = 2 * 1024 * 1024;
const SCHEMA: &str = "guard.scanner-security-category.v1";
const COMPLETE_SCHEMA: &str = "guard.scanner-security-category.v2";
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
#[serde(deny_unknown_fields)]
struct FlatFunctionWire {
    positional_only: Vec<String>,
    regular: Vec<String>,
    keyword_only: Vec<String>,
    used_index: usize,
    parameters: Vec<String>,
    local_tree: Vec<LocalNode>,
    body: Vec<Node>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FlatFacts {
    state: String,
    root: Node,
    functions: BTreeMap<String, FlatFunctionWire>,
}
#[derive(Deserialize)]
#[serde(untagged)]
enum UsedMaskWire {
    Dense(String),
    Sparse(Vec<u32>),
}
#[derive(Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
enum PythonFacts {
    NotApplicable,
    SizeLimit,
    ParseOrFactLimit,
    FlatParsed {
        arena: Vec<(String, Value)>,
        strings: Vec<String>,
        used_names: Vec<String>,
        used_masks: Vec<UsedMaskWire>,
    },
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
    #[serde(default)]
    unicode_version: Option<String>,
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
fn spans_valid(spans: &[(usize, usize)], n: usize, allow_empty: bool, max_spans: usize) -> bool {
    spans.len() <= max_spans
        && spans
            .iter()
            .all(|(a, b)| (a < b || allow_empty && a == b) && *b <= n)
        && spans.windows(2).all(|p| p[0] <= p[1])
}
fn project_file(raw: &[u8], max_wire: usize) -> Result<Value, String> {
    if raw.len() > max_wire {
        return Err(INVALID.into());
    }
    let request: Request = serde_json::from_slice(raw).map_err(|_| INVALID)?;
    let profile = match (request.schema.as_str(), request.unicode_version.as_deref()) {
        (SCHEMA, None) if max_wire == MAX_WIRE => Profile::U15,
        (COMPLETE_SCHEMA, Some(version)) => Profile::from_version(version).ok_or(INVALID)?,
        _ => return Err(INVALID.into()),
    };
    // Flat facts may represent legal deeply nested Python syntax. Their shallow
    // wire is decoded on a private bounded stack so reconstruction, evaluation,
    // and destruction cannot exhaust the default launcher stack.
    if matches!(&request.python, PythonFacts::FlatParsed { .. }) {
        if request.schema != COMPLETE_SCHEMA {
            return Err(INVALID.into());
        }
        return std::thread::scope(|scope| {
            std::thread::Builder::new()
                .stack_size(32 * 1024 * 1024)
                .spawn_scoped(scope, move || {
                    unicode_profile::with_profile(profile, || project_request(raw, request))
                })
                .map_err(|_| INVALID)?
                .join()
                .map_err(|_| INVALID)?
        });
    }
    unicode_profile::with_profile(profile, || project_request(raw, request))
}
fn function_id(raw: &str) -> Result<usize, &'static str> {
    let id = raw.parse::<usize>().map_err(|_| INVALID)?;
    if id == 0 || id.to_string() != raw {
        return Err(INVALID);
    }
    Ok(id)
}
fn analyze_facts(
    root: &Node,
    functions: &BTreeMap<usize, Function>,
    n: usize,
) -> Result<(&'static str, BTreeSet<usize>, bool), &'static str> {
    let r = python_engine::analyze(root, functions, |s| {
        credential_name::credential_name(s, false)
    });
    if r.lines.iter().any(|i| *i == 0 || *i > n + 1) {
        return Err(INVALID);
    }
    Ok(("parsed", r.lines, r.incomplete))
}
fn project_request(raw: &[u8], request: Request) -> Result<Value, String> {
    if request.source_base64.len() > 22_369_624
        || request.path_parts.is_empty()
        || request.path_parts.len() > 256
        || (request.schema == SCHEMA && request.workflow.len() > 4096)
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
    let complete = request.schema == COMPLETE_SCHEMA;
    let symbolic_cap = if complete { n.min(1_048_576) } else { 65_536 };
    if !spans_valid(&request.python_symbolic, n, false, symbolic_cap)
        || request
            .lexical_text_spans
            .as_ref()
            .is_some_and(|s| !spans_valid(s, n, true, 65_536))
        || request.tsx_code_limit.is_some_and(|v| v > n)
    {
        return Err(INVALID.into());
    }
    if request.schema == COMPLETE_SCHEMA
        && (request.lexical_text_spans.is_some() || request.tsx_code_limit.is_some())
    {
        return Err(INVALID.into());
    }
    if complete && !request.workflow.is_empty() {
        let count = request.workflow.len();
        let maximum = n.checked_add(count).ok_or(INVALID)?;
        if n > 1_048_576
            || count > n
            || request
                .workflow
                .iter()
                .try_fold(0usize, |sum, w| sum.checked_add(w.text.chars().count()))
                .is_none_or(|sum| sum > maximum)
            || request
                .workflow
                .iter()
                .try_fold(0usize, |sum, w| sum.checked_add(w.file_line_starts.len()))
                .is_none_or(|sum| sum > maximum)
            || request
                .workflow
                .iter()
                .try_fold(0usize, |sum, w| sum.checked_add(w.script_line_starts.len()))
                .is_none_or(|sum| sum > maximum)
        {
            return Err(INVALID.into());
        }
    }
    let parts = request
        .path_parts
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>();
    let suffix = request.suffix.as_str();
    let (native_limit, native_lexical) = if request.schema == COMPLETE_SCHEMA {
        match suffix.to_lowercase().as_str() {
            ".tsx" => match super::script_lex::code_before_tags(text) {
                Some((limit, spans)) => (Some(limit), Some(spans)),
                None => (None, None),
            },
            ".ts" | ".mts" | ".cts" => (None, super::script_lex::script_text_spans(text)),
            _ => (None, None),
        }
    } else {
        (None, None)
    };
    let lexical = if request.schema == COMPLETE_SCHEMA {
        native_lexical.as_deref()
    } else {
        request.lexical_text_spans.as_deref()
    };
    let code_limit = if request.schema == COMPLETE_SCHEMA {
        native_limit
    } else {
        request.tsx_code_limit
    };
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
        PythonFacts::FlatParsed {
            arena,
            strings,
            used_names,
            used_masks,
        } if complete && applicable && n <= 128 * 1024 => {
            let facts = super::python_fact_arena::decode(arena, strings, n)?;
            let parsed: FlatFacts = serde_json::from_value(facts).map_err(|_| INVALID)?;
            if parsed.state != "parsed"
                || parsed.functions.len() > n
                || used_names.len() > n
                || used_masks.len() > parsed.functions.len()
                || used_names.windows(2).any(|p| p[0] >= p[1])
            {
                return Err(INVALID.into());
            }
            let names_budget = n.saturating_mul(64).saturating_add(1024 * 1024);
            let remaining = used_names
                .iter()
                .try_fold(names_budget, |left, name| left.checked_sub(name.len()))
                .ok_or(INVALID)?;
            let width = used_names.len().div_ceil(8);
            // Charge each function mask and name table against the wire bound.
            use super::python_arguments::UsedMask;
            let mut mask_budget = MAX_SINGLE_WIRE
                .checked_sub(names_budget - remaining)
                .ok_or(INVALID)?;
            let encoded_width = width.div_ceil(3).checked_mul(4).ok_or(INVALID)?;
            let used_map = Arc::new(
                used_names
                    .into_iter()
                    .enumerate()
                    .map(|(i, name)| (name, i))
                    .collect::<BTreeMap<_, _>>(),
            );
            // Charge storage before constructing any decoded membership set.
            for wire in &used_masks {
                let size = match wire {
                    UsedMaskWire::Dense(encoded) if encoded.len() == encoded_width => width,
                    UsedMaskWire::Dense(_) => return Err(INVALID.into()),
                    UsedMaskWire::Sparse(indices) => {
                        let size = indices.len().checked_mul(4).ok_or(INVALID)?;
                        if size >= width
                            || indices.windows(2).any(|w| w[0] >= w[1])
                            || indices
                                .last()
                                .is_some_and(|&i| i as usize >= used_map.len())
                        {
                            return Err(INVALID.into());
                        }
                        size
                    }
                };
                mask_budget = mask_budget.checked_sub(size).ok_or(INVALID)?;
            }
            let mut masks = Vec::with_capacity(used_masks.len());
            for wire in used_masks {
                let mask = match wire {
                    UsedMaskWire::Sparse(indices) => UsedMask::Sparse(indices),
                    UsedMaskWire::Dense(encoded) => {
                        let mask = STANDARD.decode(&encoded).map_err(|_| INVALID)?;
                        if mask.len() != width
                            || STANDARD.encode(&mask) != encoded
                            || (used_map.len() % 8 != 0
                                && mask
                                    .last()
                                    .is_some_and(|b| (*b >> (used_map.len() % 8)) != 0))
                        {
                            return Err(INVALID.into());
                        }
                        UsedMask::Dense(mask)
                    }
                };
                masks.push(Arc::new(mask));
            }
            let f = parsed
                .functions
                .into_iter()
                .map(|(raw_id, x)| {
                    let id = function_id(&raw_id)?;
                    let mask = masks.get(x.used_index).ok_or(INVALID)?.clone();
                    Ok((
                        id,
                        Function {
                            positional_only: x.positional_only,
                            regular: x.regular,
                            keyword_only: x.keyword_only,
                            used: UsedNames::Indexed {
                                names: used_map.clone(),
                                mask,
                            },
                            locals: local_names(x.parameters, &x.local_tree),
                            body: x.body,
                        },
                    ))
                })
                .collect::<Result<BTreeMap<_, _>, &str>>()?;
            analyze_facts(&parsed.root, &f, n)?
        }
        PythonFacts::Parsed { root, functions }
            if !complete && applicable && n <= 128 * 1024 && functions.len() <= 65_536 =>
        {
            let f = functions
                .into_iter()
                .map(|(raw_id, x)| {
                    let id = function_id(&raw_id)?;
                    Ok((
                        id,
                        Function {
                            positional_only: x.positional_only,
                            regular: x.regular,
                            keyword_only: x.keyword_only,
                            used: x.used.into(),
                            locals: local_names(x.parameters, &x.local_tree),
                            body: x.body,
                        },
                    ))
                })
                .collect::<Result<BTreeMap<_, _>, &str>>()?;
            analyze_facts(&root, &f, n)?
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
                lexical_text_spans: lexical,
                tsx_code_limit: code_limit,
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
        json!({"schema":request.schema,"request_sha256":sha(raw),"body":{"literal":literal.flatten(),"literal_budget":literal.is_none()&&runtime_count<=request.max_matches,"runtime_budget":runtime_count>request.max_matches,"shell_findings":shell_findings,"python_state":python_state,"python_lines":python_lines,"python_incomplete":incomplete,"approval":approval}}),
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
        return project_file(raw, MAX_WIRE);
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
        let answer = project_file(request.as_bytes(), MAX_WIRE)?;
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

/// A dedicated bounded route for one complete large v2 file. Batch bounds
/// remain unchanged; the caller does not replay a prior dispatched batch.
pub(crate) fn project_large_file(raw: &[u8]) -> Result<Value, String> {
    project_file(raw, MAX_SINGLE_WIRE)
}

#[cfg(test)]
#[path = "wire_tests.rs"]
mod tests;
