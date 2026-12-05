use super::{MAX_FACT_DEPTH, MAX_FACT_NODES, MAX_SELECTOR_VALUE_BYTES};
use guard_contracts::PreToolActionTypeV1;
use guard_secure_fs::sensitive_path_family;
use serde_json::{Map, Value};
use std::path::Path;

mod policy_enforcement_facts_schema;
mod policy_enforcement_facts_search;
mod policy_enforcement_facts_tools;

pub(super) use policy_enforcement_facts_tools::{
    classify_tool_name, preferred_tool_name, risk_classes,
};

const PUBLISHER_KEYS: &[&str] = &[
    "publisher",
    "publisher_id",
    "publisherId",
    "publisher_name",
    "publisherName",
];
const ARTIFACT_KEYS: &[&str] = &[
    "artifact",
    "artifact_id",
    "artifactId",
    "package",
    "package_name",
    "packageName",
    "plugin_id",
    "pluginId",
    "extension_id",
    "extensionId",
    "skill_id",
    "skillId",
];
pub(super) const PATH_KEYS: &[&str] = &[
    "path",
    "file",
    "file_path",
    "filePath",
    "target_file",
    "targetFile",
    "target_directory",
    "targetDirectory",
];
const CHANGED_BOOL_KEYS: &[&str] = &[
    "changed",
    "hash_changed",
    "hashChanged",
    "changed_hash",
    "changedHash",
    "source_changed",
    "sourceChanged",
    "source_hash_changed",
    "sourceHashChanged",
    "content_changed",
    "contentChanged",
];
const CHANGED_CAPABILITY_KEYS: &[&str] = &["changed_capabilities", "changedCapabilities"];
/// Subtrees the model or the tool authored. A `changed` flag or hash pair in
/// tool arguments or output is data, not Guard's artifact-change evidence.
const MODEL_AUTHORED_KEYS: &[&str] = &[
    "tool_input",
    "toolInput",
    "tool_response",
    "toolResponse",
    "tool_output",
    "toolOutput",
    "arguments",
    "args",
    "params",
    "parameters",
    "input",
    "content",
    "output",
    "result",
];

#[derive(Debug, Default)]
pub(super) struct PolicyFacts {
    pub(super) publisher: Option<String>,
    pub(super) artifact: Option<String>,
    pub(super) changed_hash: bool,
    pub(super) sensitive_target: bool,
    pub(super) publisher_relevant: bool,
}

/// The same total order as the Python action lattice and the v3 snapshot
/// validator.  Keep this local to the native data plane so policy composition
/// cannot depend on a Python semantic helper.
pub(super) fn collect_fact_maps<'a>(
    value: &'a Value,
    depth: usize,
    nodes: &mut usize,
    output: &mut Vec<&'a Map<String, Value>>,
) -> Result<(), String> {
    if depth > MAX_FACT_DEPTH {
        return Err("native_policy_request_bounds_exceeded".to_owned());
    }
    *nodes = nodes.saturating_add(1);
    if *nodes > MAX_FACT_NODES {
        return Err("native_policy_request_bounds_exceeded".to_owned());
    }
    match value {
        Value::Object(record) => {
            output.push(record);
            for child in record.values() {
                collect_fact_maps(child, depth.saturating_add(1), nodes, output)?;
            }
        }
        Value::Array(items) => {
            for child in items {
                collect_fact_maps(child, depth.saturating_add(1), nodes, output)?;
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
    }
    Ok(())
}

/// The maps outside model-authored subtrees. The payload already passed
/// `collect_fact_maps`, so this subset walk stays within the same bounds.
fn guard_authored_maps<'a>(
    value: &'a Value,
    depth: usize,
    output: &mut Vec<&'a Map<String, Value>>,
) {
    if depth > MAX_FACT_DEPTH {
        return;
    }
    match value {
        Value::Object(record) => {
            output.push(record);
            for (key, child) in record {
                if !MODEL_AUTHORED_KEYS.contains(&key.as_str()) {
                    guard_authored_maps(child, depth.saturating_add(1), output);
                }
            }
        }
        Value::Array(items) => {
            for child in items {
                guard_authored_maps(child, depth.saturating_add(1), output);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
    }
}

pub(super) fn bounded_selector_value(value: &str) -> Result<String, String> {
    let value = value.trim();
    if value.is_empty()
        || value.len() > MAX_SELECTOR_VALUE_BYTES
        || value.chars().count() > MAX_SELECTOR_VALUE_BYTES
    {
        return Err("native_policy_selector_invalid".to_owned());
    }
    Ok(value.to_owned())
}

pub(super) fn optional_identity(
    maps: &[&Map<String, Value>],
    keys: &[&str],
) -> Result<Option<String>, String> {
    let mut selected: Option<String> = None;
    for record in maps {
        for key in keys {
            let Some(value) = record.get(*key) else {
                continue;
            };
            // Some harnesses carry a full artifact/publisher object. It is not
            // an authenticated selector, so leave it unknown and apply the
            // conservative unknown-publisher floor instead of guessing.
            let Some(value) = value.as_str() else {
                if key.ends_with("_id") || key.ends_with("Id") {
                    return Err("native_policy_selector_invalid".to_owned());
                }
                continue;
            };
            let value = bounded_selector_value(value)?;
            if selected
                .as_deref()
                .is_some_and(|previous| previous != value)
            {
                return Err("native_policy_selector_conflict".to_owned());
            }
            selected = Some(value);
        }
    }
    Ok(selected)
}

fn identity_metadata_supplied(maps: &[&Map<String, Value>], keys: &[&str]) -> bool {
    maps.iter().any(|record| {
        keys.iter().any(|key| {
            record
                .get(*key)
                .is_some_and(|value| !value.is_null() && !value.is_string())
        })
    })
}

pub(super) fn path_values_sensitive(
    maps: &[&Map<String, Value>],
    cwd: Option<&str>,
    template_relief: bool,
) -> Result<bool, String> {
    let mut sensitive = false;
    for record in maps {
        for key in PATH_KEYS {
            let Some(value) = record.get(*key) else {
                continue;
            };
            let values: Vec<&str> = match value {
                Value::String(value) => vec![value.as_str()],
                Value::Array(values) => values
                    .iter()
                    .map(|item| {
                        item.as_str()
                            .ok_or_else(|| "native_policy_path_invalid".to_owned())
                    })
                    .collect::<Result<_, _>>()?,
                // An object under `file` or `path` is metadata, not a path
                // selector. The native source reader still validates it.
                Value::Object(_) | Value::Null | Value::Bool(_) | Value::Number(_) => continue,
            };
            sensitive |= values.into_iter().any(|value| {
                // The name screen reads a committed `.env.example` as the
                // local dotenv file it is named after. The repository's index
                // and the secret scan a tracked document already passes are
                // what tell the two apart, and this screen has no working
                // directory of its own to resolve the name against, so the
                // request's own directory answers it. Every other family, and
                // an untracked or value-bearing template, stays sensitive.
                // The relief is a read's alone: a request that writes the
                // template is not the read the gate allowed, and a write can
                // put a live value into the file the next read would then be
                // relieved of, so `template_relief` withholds it there.
                // A committed page named for the key it documents
                // (`private-key-jwt-client-auth.md`) is read past the
                // key-name rule on the same terms.
                sensitive_path_family(Path::new(value)).is_some()
                    && !(template_relief
                        && (guard_command::pretool::proven_tracked_dotenv_template(value, cwd)
                            || guard_command::pretool::proven_tracked_key_named_document(
                                value, cwd,
                            )))
            });
        }
    }
    Ok(sensitive)
}

pub(super) fn sensitive_key(key: &str) -> bool {
    let normalized = key.to_ascii_lowercase().replace(['_', '-'], "");
    [
        "password",
        "passwd",
        "secret",
        "token",
        "credential",
        "privatekey",
        "apikey",
        "accesskey",
        "authorization",
    ]
    .iter()
    .any(|marker| normalized.contains(marker))
}

/// Borrow only the top-level arguments of a known Codex command envelope.
/// The caller supplies the normalized `codex` harness; other harness names,
/// tools, action types and empty commands retain ordinary sensitive-key checks.
fn codex_command_budget_input<'a>(
    payload: &'a Value,
    harness: &str,
    action_type: PreToolActionTypeV1,
) -> Option<&'a Map<String, Value>> {
    if harness != "codex" || action_type != PreToolActionTypeV1::Command {
        return None;
    }
    let envelope = payload.as_object()?;
    if !matches!(
        envelope.get("tool_name").and_then(Value::as_str),
        Some("exec_command" | "functions.exec_command")
    ) {
        return None;
    }
    let input = envelope.get("tool_input")?.as_object()?;
    let command = input.get("cmd")?.as_str()?;
    if command.trim().is_empty() {
        return None;
    }
    Some(input)
}

/// Borrow only the top-level arguments of an Oh My Pi `goal` envelope. `goal`
/// keeps the session's own objective and an optional integer budget counting
/// the tokens it may spend; that count is metadata, not a credential. Other
/// harness names, tools and input shapes retain ordinary sensitive-key checks.
fn omp_goal_budget_input<'a>(payload: &'a Value, harness: &str) -> Option<&'a Map<String, Value>> {
    if harness != "omp" {
        return None;
    }
    let envelope = payload.as_object()?;
    if envelope.get("tool_name").and_then(Value::as_str) != Some("goal") {
        return None;
    }
    let input = envelope.get("tool_input")?.as_object()?;
    let published_shape = |key: &str, value: &Value| match key {
        "op" => matches!(
            value.as_str(),
            Some("complete" | "create" | "drop" | "get" | "resume")
        ),
        "objective" => value.is_string(),
        "token_budget" => value.as_u64().is_some(),
        _ => false,
    };
    if !input.contains_key("op") || !input.iter().all(|(key, value)| published_shape(key, value)) {
        return None;
    }
    Some(input)
}

/// `maps` carries every map of the payload and supplies the path selectors and
/// the native `sensitive_target` verdict. `key_maps` is the subset whose key
/// names are selectors rather than labels, so a filtered map keeps its path
/// floor while its field names stop reading as credentials.
pub(super) fn payload_sensitive_target(
    maps: &[&Map<String, Value>],
    key_maps: &[&Map<String, Value>],
    codex_budget_input: Option<&Map<String, Value>>,
    codex_wait_process: Option<&Map<String, Value>>,
    omp_goal_input: Option<&Map<String, Value>>,
    cwd: Option<&str>,
    template_relief: bool,
) -> Result<bool, String> {
    let mut sensitive = path_values_sensitive(maps, cwd, template_relief)?;
    // A native verdict is read wherever it appears, including inside a map
    // whose names are labels.
    for record in maps {
        if let Some(value) = record.get("sensitive_target") {
            sensitive |= value
                .as_bool()
                .ok_or_else(|| "native_policy_sensitive_target_invalid".to_owned())?;
        }
    }
    // Traversal borrows maps from the original JSON tree. Identity, rather
    // than value equality, excludes nested and sibling copies. Zero is also
    // numeric metadata; this does not interpret its budget semantics or relax
    // command, path, intrinsic or managed floors.
    for record in key_maps {
        for (key, value) in *record {
            if key != "sensitive_target"
                && sensitive_key(key)
                && !((key == "max_output_tokens"
                    && value.as_u64().is_some()
                    && codex_budget_input.is_some_and(|input| std::ptr::eq(*record, input)))
                    || (key == "startToken"
                        && codex_wait_process.is_some_and(|input| std::ptr::eq(*record, input)))
                    || (key == "token_budget"
                        && value.as_u64().is_some()
                        && omp_goal_input.is_some_and(|input| std::ptr::eq(*record, input))))
            {
                // Only the numeric budget in this exact Codex command or
                // Oh My Pi goal argument object is metadata. Credential-shaped
                // strings, nested data and every other sensitive selector
                // still count.
                sensitive = true;
            }
        }
    }
    Ok(sensitive)
}

fn codex_browser_process_metadata<'a>(
    payload: &'a Value,
    harness: &str,
) -> Option<&'a Map<String, Value>> {
    if harness != "codex" {
        return None;
    }
    let process = payload
        .as_object()?
        .get("guard_codex_browser_wait_process")?
        .as_object()?;
    if process.len() != 2
        || !process
            .get("pid")?
            .as_u64()
            .is_some_and(|pid| pid > 0 && pid <= u32::MAX as u64)
    {
        return None;
    }
    let token = process.get("startToken")?.as_str()?;
    let valid = if let Some(ticks) = token
        .strip_prefix("linux:")
        .or_else(|| token.strip_prefix("windows:"))
    {
        !ticks.is_empty() && ticks.len() <= 20 && ticks.bytes().all(|ch| ch.is_ascii_digit())
    } else if let Some(started) = token.strip_prefix("posix:") {
        let fields: Vec<_> = started.split_whitespace().collect();
        fields.len() == 5
            && matches!(
                fields[0],
                "Mon" | "Tue" | "Wed" | "Thu" | "Fri" | "Sat" | "Sun"
            )
            && matches!(
                fields[1],
                "Jan"
                    | "Feb"
                    | "Mar"
                    | "Apr"
                    | "May"
                    | "Jun"
                    | "Jul"
                    | "Aug"
                    | "Sep"
                    | "Oct"
                    | "Nov"
                    | "Dec"
            )
            && fields[2].len() <= 2
            && fields[2]
                .parse::<u8>()
                .is_ok_and(|day| (1..=31).contains(&day))
            && fields[3].len() == 8
            && fields[3].split(':').count() == 3
            && fields[3]
                .split(':')
                .zip([23, 59, 60])
                .all(|(field, limit)| {
                    field.len() == 2 && field.parse::<u8>().is_ok_and(|value| value <= limit)
                })
            && fields[4].len() == 4
            && fields[4].bytes().all(|ch| ch.is_ascii_digit())
    } else {
        false
    };
    valid.then_some(process)
}

pub(super) fn optional_changed_bool(maps: &[&Map<String, Value>]) -> Result<bool, String> {
    let mut selected: Option<bool> = None;
    let mut select = |value: bool| -> Result<(), String> {
        if selected.is_some_and(|previous| previous != value) {
            return Err("native_policy_changed_hash_conflict".to_owned());
        }
        selected = Some(value);
        Ok(())
    };
    for record in maps {
        for key in CHANGED_BOOL_KEYS {
            let Some(value) = record.get(*key) else {
                continue;
            };
            let value = value
                .as_bool()
                .ok_or_else(|| "native_policy_changed_hash_invalid".to_owned())?;
            select(value)?;
        }
        for key in CHANGED_CAPABILITY_KEYS {
            let Some(value) = record.get(*key) else {
                continue;
            };
            match value {
                Value::String(value) => {
                    let changed = value.trim().eq_ignore_ascii_case("changed_hash")
                        || value.trim().eq_ignore_ascii_case("hash_changed")
                        || value.trim().eq_ignore_ascii_case("source_changed");
                    if changed {
                        select(true)?;
                    }
                }
                Value::Array(values) => {
                    for item in values {
                        let item = item
                            .as_str()
                            .ok_or_else(|| "native_policy_changed_hash_invalid".to_owned())?;
                        if item.eq_ignore_ascii_case("changed_hash")
                            || item.eq_ignore_ascii_case("hash_changed")
                            || item.eq_ignore_ascii_case("source_changed")
                        {
                            select(true)?;
                        }
                    }
                }
                _ => return Err("native_policy_changed_hash_invalid".to_owned()),
            }
        }
    }
    Ok(selected.unwrap_or(false))
}

pub(super) fn optional_hash(
    maps: &[&Map<String, Value>],
    keys: &[&str],
) -> Result<Option<String>, String> {
    let mut selected: Option<String> = None;
    for record in maps {
        for key in keys {
            let Some(value) = record.get(*key) else {
                continue;
            };
            let Some(value) = value.as_str() else {
                return Err("native_policy_changed_hash_invalid".to_owned());
            };
            let value = bounded_selector_value(value)?;
            if selected
                .as_deref()
                .is_some_and(|previous| previous != value)
            {
                return Err("native_policy_changed_hash_conflict".to_owned());
            }
            selected = Some(value);
        }
    }
    Ok(selected)
}

pub(super) fn payload_changed_hash(maps: &[&Map<String, Value>]) -> Result<bool, String> {
    let explicit = optional_changed_bool(maps)?;
    let previous = optional_hash(
        maps,
        &["previous_hash", "previousHash", "prior_hash", "priorHash"],
    )?;
    let current = optional_hash(
        maps,
        &[
            "current_hash",
            "currentHash",
            "actual_hash",
            "actualHash",
            "source_hash",
            "sourceHash",
            "output_sha256",
            "outputSha256",
        ],
    )?;
    Ok(explicit || previous.is_some() && current.is_some() && previous != current)
}

/// `read_request` says the call this payload describes only reads what it
/// names. The template relief the read gate grants belongs to that request
/// alone, so every caller states it rather than letting an action type that
/// can also write borrow it. `cwd` is the working directory the hook
/// reports, the one the read gate resolved the request against.
pub(super) fn payload_facts(
    payload: &Value,
    harness: &str,
    action_type: PreToolActionTypeV1,
    read_request: bool,
    reason_code: &str,
    cwd: Option<&str>,
) -> Result<PolicyFacts, String> {
    // The read gate resolves a relative path against the hook's verified
    // working directory, so the relief it grants is proven against the same
    // one. The payload's own `cwd` answers only a caller that has none.
    let cwd = cwd.or_else(|| payload.get("cwd").and_then(Value::as_str));
    let mut maps = Vec::new();
    let mut nodes = 0usize;
    collect_fact_maps(payload, 0, &mut nodes, &mut maps)?;
    // Result-schema property names are labels, not authority selectors. Do
    // not parse a publisher_id or artifact_id label as an identity before
    // the schema-name filter is applied.
    let scanned = policy_enforcement_facts_schema::without_schema_names(&maps, payload, harness);
    let publisher = optional_identity(&scanned, PUBLISHER_KEYS)?;
    let artifact = optional_identity(&scanned, ARTIFACT_KEYS)?;
    // An object outside the schema is still publisher metadata.
    let unusable_identity = identity_metadata_supplied(&scanned, PUBLISHER_KEYS)
        || identity_metadata_supplied(&scanned, ARTIFACT_KEYS);
    let budget_input = codex_command_budget_input(payload, harness, action_type);
    // Only an exact root-level, syntactically bounded process start identity
    // is timing metadata. Nested copies, extra keys, credentials and command
    // floors retain ordinary enforcement. This grants no process authority.
    let wait_process = codex_browser_process_metadata(payload, harness);
    // The field names of a `task` result schema, and of the verified report
    // that answers one, are labels, not credentials.
    let named = policy_enforcement_facts_schema::without_result_labels(
        &scanned,
        payload,
        harness,
        reason_code,
    );
    // An Oh My Pi goal input whose every field matches the tool's published
    // shape carries a token count, not a credential.
    let goal_input = omp_goal_budget_input(payload, harness);
    let sensitive_target = payload_sensitive_target(
        &scanned,
        &named,
        budget_input,
        wait_process,
        goal_input,
        cwd,
        // Only a read is the request the read gate proved the template for.
        // A write, a configuration change, an MCP call that writes and every
        // other action keep the family screen, because what they put in the
        // file is not what the gate scanned.
        read_request,
    )? || policy_enforcement_facts_search::pattern_names_credential_file(
        payload,
    ) || reason_code.contains("secret")
        || reason_code.contains("credential")
        || reason_code.contains("exfiltration");
    // A harness code tool proven to run only a constant has no effect a
    // publisher could make worse; a declared publisher still counts. The
    // Claude app's own in-process tools have no publisher but the app.
    let publisher_relevant = publisher.is_some()
        || artifact.is_some()
        || unusable_identity
        || action_type == PreToolActionTypeV1::Package
        || (action_type == PreToolActionTypeV1::McpTool
            && !matches!(
                reason_code,
                "native_pure_constant_eval" | "native_claude_host_tool"
            ));
    let mut change_maps = Vec::new();
    guard_authored_maps(payload, 0, &mut change_maps);
    Ok(PolicyFacts {
        publisher,
        artifact,
        changed_hash: payload_changed_hash(&change_maps)?,
        sensitive_target,
        publisher_relevant,
    })
}
