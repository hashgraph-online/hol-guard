//! Portable plugin scanner report projection. Never expose handler or selector data.
use serde_json::{json, Map, Value};

const HOOKS: [&str; 5] = [
    "SessionStart",
    "UserPromptSubmit",
    "PreToolUse",
    "PostToolUse",
    "Stop",
];
const MODES: [&str; 2] = ["bundled", "host"];

fn diagnostic_code(value: &str) -> bool {
    let mut bytes = value.bytes();
    value.len() <= 80
        && bytes.next().is_some_and(|first| first.is_ascii_lowercase())
        && bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

fn section(value: &str) -> bool {
    !value.is_empty()
        && value
            .split('.')
            .all(|item| !item.is_empty() && item.bytes().all(|b| b.is_ascii_digit()))
}

fn diagnostic_location(path: &Value) -> Option<&'static str> {
    let path = path.as_str()?;
    match path {
        "plugin.json" => Some("plugin.json"),
        "mcp.json" => Some("mcp.json"),
        "hooks.json" => Some("hooks.json"),
        "skills" => Some("skills"),
        _ if path.starts_with("hooks.json#/hooks/") => Some("hooks.json"),
        _ if path.starts_with("mcp.json#/mcpServers/") => Some("mcp.json"),
        _ if path.starts_with("skills/") && path.ends_with("/SKILL.md") => Some("skills"),
        _ => None,
    }
}

fn hook_metadata(components: &Value) -> Option<Map<String, Value>> {
    let hooks = components.get("hooks")?.as_object()?;
    let execution = components.get("hook_execution")?.as_object()?;
    if hooks.len() != execution.len()
        || hooks
            .keys()
            .any(|key| !execution.contains_key(key) || !HOOKS.contains(&key.as_str()))
    {
        return None;
    }
    let mut metadata = Map::new();
    let mut total = 0u64;
    for (event, count) in hooks {
        let count = count.as_u64().filter(|n| *n > 0)?;
        let modes = execution.get(event)?.as_object()?;
        if modes.len() != MODES.len() || MODES.iter().any(|key| !modes.contains_key(*key)) {
            return None;
        }
        let actual = modes
            .get("bundled")?
            .as_u64()?
            .checked_add(modes.get("host")?.as_u64()?)?;
        if actual != count {
            return None;
        }
        total = total.checked_add(count)?;
        for mode in MODES {
            let value = modes.get(mode)?.as_u64()?;
            if value > 0 {
                metadata.insert(
                    format!("portable_hook_{mode}:{event}"),
                    json!(value.to_string()),
                );
            }
        }
    }
    metadata.insert("valid_hook_handlers".into(), json!(total.to_string()));
    Some(metadata)
}

/// Compact, redacted scanner facts admitted by native conformance validation.
pub(super) fn project(report: &Value, spec: &str, version: &str, package_index: u64) -> Value {
    let mut metadata = Map::new();
    metadata.insert("spec".into(), json!(spec));
    let is_11 = version == "1.1";
    let parsed = report
        .get("passed")
        .and_then(Value::as_bool)
        .zip(report.get("diagnostics").and_then(Value::as_array));
    let Some((passed, diagnostics)) = parsed.filter(|_| !is_11 || report["spec"] == spec) else {
        return json!({"schema":"guard.agent-plugins-scanner.v1","package_index":package_index,
            "spec":spec,"state":"unavailable","diagnostics":[],"metadata":metadata});
    };
    let mut rows = Vec::new();
    let mut errors = 0usize;
    let mut unsupported = false;
    for diagnostic in diagnostics {
        let Some(code) = diagnostic
            .get("code")
            .and_then(Value::as_str)
            .filter(|v| diagnostic_code(v))
        else {
            continue;
        };
        let Some(level) = diagnostic
            .get("level")
            .and_then(Value::as_str)
            .filter(|v| matches!(*v, "error" | "warning"))
        else {
            continue;
        };
        errors += usize::from(level == "error");
        unsupported |= code == "spec_version_unsupported";
        let section = diagnostic
            .get("section")
            .and_then(Value::as_str)
            .filter(|v| section(v));
        rows.push(json!({"code":code,"level":level,"section":section,"location":diagnostic_location(&diagnostic["path"])}));
    }
    let mut complete = rows.len() == diagnostics.len() && passed == (errors == 0);
    if let Some(summary) = report.get("summary") {
        complete &= summary.get("errors").and_then(Value::as_u64) == Some(errors as u64)
            && summary.get("warnings").and_then(Value::as_u64)
                == Some((rows.len() - errors) as u64);
    }
    if is_11 {
        match hook_metadata(&report["components"]) {
            None => complete = false,
            Some(hooks) if complete => metadata.extend(hooks),
            Some(_) => {}
        }
    }
    let state = if unsupported {
        metadata.clear();
        metadata.insert("spec".into(), json!("unsupported"));
        "unsupported"
    } else if complete {
        metadata.insert("conformant".into(), json!(passed.to_string()));
        if passed {
            "passed"
        } else {
            "failed"
        }
    } else {
        "partial"
    };
    json!({"schema":"guard.agent-plugins-scanner.v1","package_index":package_index,
        "spec":spec,"state":state,"diagnostics":rows,"metadata":metadata})
}

/// Preserve the unqualified conformance result, and use compact scanner data
/// only when the caller explicitly selected the new feature.
pub(crate) fn conformance_request(
    root: &std::path::Path,
    spec: &str,
    strict: bool,
    scanner_package_index: Option<u64>,
) -> Result<Value, String> {
    let version = match spec {
        super::SPEC => super::SpecVersion::V1_0,
        super::SPEC_1_1 => super::SpecVersion::V1_1,
        _ => return Err("plugin_kit_spec_unsupported".to_owned()),
    };
    let report = super::check(root, strict, version);
    let Some(index) = scanner_package_index else {
        return Ok(report);
    };
    // Preserve the previous bounded response. A result that was too large for
    // the existing transport must not become a clean conformance result.
    const OUTPUT_LIMIT: usize = 16 * 1024 * 1024;
    const ENVELOPE_BYTES: usize = 22; // {"ok":true,"result":...} plus newline
    let raw_len = serde_json::to_vec(&report).map_or(usize::MAX, |raw| raw.len());
    if raw_len.saturating_add(ENVELOPE_BYTES) > OUTPUT_LIMIT {
        return Err("plugin_kit_encode_failed".to_owned());
    }
    let projected = project(
        &report,
        spec,
        match version {
            super::SpecVersion::V1_0 => "1.0",
            super::SpecVersion::V1_1 => "1.1",
        },
        index,
    );
    Ok(projected)
}
