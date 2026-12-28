//! Bind a workspace plan to its authorized text before either launcher runs.
//! This read-only operation cannot grant access or select an executable.
use guard_command::workspace_launch::{
    LINUX_BACKEND, LINUX_SHELLS, MAC_BACKEND, MAC_SHELL, PLAN_FIELDS,
};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

pub(crate) const COMMAND_FEATURE: &str = "workspace-command-binding-v1";
pub(crate) const FEATURE: &str = "workspace-command-binding-v2";
pub(crate) const COMMAND: &str = "workspace-command-binding";

pub(crate) fn checks<'a>(command: &'a str, suffix: &str) -> Option<&'a str> {
    if suffix.is_empty() {
        return None;
    }
    let head = command.trim().strip_suffix(suffix)?.trim_end();
    let checks = head.strip_suffix("&&")?.trim_end();
    (!checks.is_empty()).then_some(checks)
}

#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) struct Binding<'a> {
    pub(crate) command: &'a str,
    pub(crate) argv: Vec<String>,
    pub(crate) prefix: Option<String>,
    pub(crate) suffix: Option<String>,
}

pub(crate) fn bind<'a>(
    plan: &Map<String, Value>,
    original: &'a str,
    publish: bool,
    backend: &str,
) -> Option<Binding<'a>> {
    if plan.len() != PLAN_FIELDS.len()
        || !PLAN_FIELDS.iter().all(|key| plan.contains_key(*key))
        || plan["backend"].as_str()? != backend
        || plan["allowed_executables"] != json!([])
    {
        return None;
    }
    let bootstrap = !plan["bootstrap_git"].is_null();
    let (command, suffix) = match (&plan["native_suffix"], publish) {
        (Value::Null, false) => (original, None),
        (Value::String(s), true) if !bootstrap && plan["prefix_command"].is_null() => {
            (checks(original, s)?, Some(s.clone()))
        }
        _ => return None,
    };
    let argv = plan["command"]
        .as_array()?
        .iter()
        .map(|v| v.as_str().map(str::to_owned))
        .collect::<Option<Vec<_>>>()?;
    let (script, words) = argv.split_last()?;
    let shell_matches = match backend {
        MAC_BACKEND => words == MAC_SHELL,
        LINUX_BACKEND => LINUX_SHELLS.into_iter().any(|shell| words == shell),
        _ => false,
    };
    if !shell_matches
        || plan["command_sha256"].as_str()? != hex::encode(Sha256::digest(script))
        || !command.ends_with(script)
        || (!bootstrap && command != script)
    {
        return None;
    }
    let prefix = match &plan["prefix_command"] {
        Value::Null => None,
        Value::String(s)
            if bootstrap
                && command.starts_with(s)
                && s.chars().count() + script.chars().count() < command.chars().count() =>
        {
            Some(s.clone())
        }
        _ => return None,
    };
    Some(Binding {
        command,
        argv,
        prefix,
        suffix,
    })
}

pub(crate) fn answer(input: &[u8]) -> Result<Value, String> {
    let invalid = "workspace_command_binding_invalid";
    let request: Value = serde_json::from_slice(input).map_err(|_| invalid)?;
    if let Some(scope) = request.get("scope") {
        let result = scope_result(&request, scope);
        return Ok(json!({"binding":result}));
    }
    let binding = bind(
        request["plan"].as_object().ok_or(invalid)?,
        request["command"].as_str().ok_or(invalid)?,
        request["publish"].as_bool().ok_or(invalid)?,
        request["backend"].as_str().ok_or(invalid)?,
    );
    Ok(json!({"command": binding.map(|b| b.command)}))
}

// Only the Unix workspace launcher can consume these plans. Other hosts
// retain the command-only protocol but never attest a Unix grant.
fn scope_result(request: &Value, scope: &Value) -> &'static str {
    #[cfg(unix)]
    if let Some(result) = crate::contained_workspace_sink::launcher_binding(request, scope) {
        return result;
    }
    let _ = (request, scope);
    "invalid"
}
