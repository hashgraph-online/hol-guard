//! Build the exact ordered live authorization requests. This never grants a run.
use crate::{
    contained_run_directory::{anchor_request, changed_command},
    mcp_proxy_shlex::join,
};
use guard_command::{
    contained_argv::planned_route_argv,
    contained_expectation::{capability_contexts, runner_rechecks},
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::path::Path;

/// An older resident can issue a live decision without understanding the newer
/// receipt projection. Only inspect the projection or resolve its directory here.
/// Never ask for a decision, consume an approval or dispatch a runner.
pub(crate) fn verify(bytes: &[u8]) -> Result<Value, String> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Verification {
        operation: String,
        input: Value,
    }
    let request: Verification =
        serde_json::from_slice(bytes).map_err(|_| "Invalid verification request".to_owned())?;
    match request.operation.as_str() {
        "contained_scope_receipt" => {
            Ok(crate::contained_run_directory::receipt_scope(request.input))
        }
        "contained_execution_step" => Ok(crate::contained_wrapper_plan_op::execution_step(
            &request.input,
        )),
        "contained_wrapper_scope" => Ok(crate::contained_run_directory::wrapper_scope(
            &request.input,
        )),
        "contained_plan_matches_steps" => Ok(bound_steps(&request.input)),
        "contained_plan_matches" => Ok(matches_plan(&request.input)),
        operation @ ("contained_expectation"
        | "contained_program"
        | "contained_resolved_program") => {
            guard_command::contained_argv::evaluate(operation, &request.input)
                .ok_or_else(|| "Missing contained verification operation".to_owned())
        }
        "contained_run_directory" => Ok(crate::contained_run_directory::directory_request(
            &request.input,
        )),
        _ => Err("Unsupported contained verification".to_owned()),
    }
}

/// Recompute from the launcher's original arguments. Never derive scope from
/// the candidate reply. A changed path between anchoring and use fails closed.
pub(crate) fn matches_plan(input: &Value) -> Value {
    let expected = serde_json::from_value::<Request>(input["request"].clone())
        .ok()
        .and_then(|request| request.answer());
    json!({"value": expected.is_some_and(|plan| input.get("reply") == Some(&plan))})
}

/// Choose the callback and receipt source only after independently binding
/// every argument, directory and receipt mode. Keep large commands in the
/// original reply, outside the resident's smaller response envelope.
pub(crate) fn bound_steps(input: &Value) -> Value {
    if matches_plan(input)["value"] != true {
        return Value::Null;
    }
    let reply = &input["reply"];
    let role = match input["request"]["operation"].as_str() {
        Some("capability") => "capability",
        Some("runner" | "anchor" | "literal") => "planned",
        _ => return Value::Null,
    };
    let Some(directories) = reply["directories"].as_array() else {
        return Value::Null;
    };
    let mode = &reply["receipt"];
    json!({"value": {
        "count": directories.len(),
        "role": role,
        "mode": mode,
        "carry": mode == "carry",
    }})
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    operation: String,
    command: Vec<String>,
    kind: Option<String>,
    profile: Option<String>,
    workspace: Option<String>,
    cwd: Option<String>,
    plan: Option<String>,
    #[serde(default)]
    wrapped: bool,
}

/// The step as its parent is asked about it, from the parent's own folder.
///
/// On Windows a build tool may be reached through a link below the run folder,
/// and cannot be placed from the parent alone, so the command names that folder.
/// The parent's policy still answers for it.
fn anchored(directory: &Path, command: &str, windows: bool) -> Option<String> {
    changed_command(windows.then_some(directory), command)
}

impl Request {
    fn directories(&self, kind: &str) -> Option<Vec<Option<&str>>> {
        let table = capability_contexts();
        let names = table
            .get(kind)?
            .get(self.profile.as_deref().unwrap_or_default())?
            .as_array()?;
        let mut result: Vec<Option<&str>> = Vec::new();
        for name in names {
            let path = match name.as_str()? {
                "workspace" => self.workspace.as_deref()?,
                "cwd" => self.cwd.as_deref()?,
                "plan" => self.plan.as_deref()?,
                _ => return None,
            };
            if path.is_empty() || path.contains('\0') {
                return None;
            }
            // Keep the caller's spelling. Resolving symlinks here would change the policy input.
            if !result
                .iter()
                .flatten()
                .any(|other| Path::new(other) == Path::new(path))
            {
                result.push(Some(path));
            }
        }
        (!result.is_empty()).then_some(result)
    }

    fn answer(&self) -> Option<Value> {
        if self.command.first()?.is_empty() || self.command.iter().any(|s| s.contains('\0')) {
            return None;
        }
        let mut directories = vec![None];
        let receipt = "live";
        let mut argv = self.command.clone();
        match self.operation.as_str() {
            "literal" => {}
            "capability" => directories = self.directories(self.kind.as_deref()?)?,
            "runner" | "anchor" => {
                let kind = self.kind.as_deref()?;
                let table = runner_rechecks();
                let rule = table.get(kind)?;
                if self.operation == "anchor" {
                    if rule["receipt"] != "anchor" {
                        return None;
                    }
                    let result = anchor_request(
                        &json!({"command": argv, "directory": self.plan.as_deref()?}),
                    );
                    argv = serde_json::from_value(result["value"].clone()).ok()?;
                    if argv.len() != self.command.len() {
                        return None;
                    }
                } else {
                    match rule["argv"].as_str()? {
                        "route" => argv = planned_route_argv(&argv),
                        "planned" => {}
                        _ => return None,
                    }
                    match rule["scope"].as_str()? {
                        "capabilities" => directories = self.directories(kind)?,
                        "caller" => {}
                        _ => return None,
                    }
                    // A peeled node command may resolve its tool from the parent.
                    // Recheck that policy even when the child accepted the plan.
                    let mut receipt = rule["receipt"].as_str()?;
                    if receipt == "anchor"
                        && self.wrapped
                        && self.cwd.as_deref()? != self.workspace.as_deref()?
                    {
                        receipt = "anchor_required";
                    }
                    return Some(
                        json!({"command": join(&argv), "directories": directories, "receipt": receipt}),
                    );
                }
            }
            _ => return None,
        }
        let mut command = join(&argv);
        if self.operation == "anchor" {
            command = anchored(Path::new(self.plan.as_deref()?), &command, cfg!(windows))?;
        }
        Some(json!({"command": command, "directories": directories, "receipt": receipt}))
    }
}

pub(crate) fn plan(bytes: &[u8]) -> Result<Value, String> {
    serde_json::from_slice::<Request>(bytes)
        .ok()
        .and_then(|request| request.answer())
        .ok_or_else(|| "Invalid contained authorization plan".to_owned())
}

#[cfg(test)]
mod tests {
    use super::anchored;
    use std::path::Path;

    #[test]
    fn a_parent_is_told_the_run_folder_on_windows_only() {
        let folder = Path::new("/work/my app");
        let command = "node /shared/vite.js build";
        assert_eq!(
            anchored(folder, command, true).unwrap(),
            format!("cd '/work/my app' && {command}")
        );
        assert_eq!(anchored(folder, command, false).unwrap(), command);
    }
}
