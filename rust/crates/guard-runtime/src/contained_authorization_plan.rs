//! Build the exact ordered live authorization requests. This never grants a run.
use crate::{contained_run_directory::anchor_request, mcp_proxy_shlex::join};
use guard_command::{
    contained_argv::planned_route_argv,
    contained_expectation::{capability_contexts, runner_rechecks},
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::path::Path;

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
                    return Some(
                        json!({"command": join(&argv), "directories": directories, "receipt": rule["receipt"].as_str()?}),
                    );
                }
            }
            _ => return None,
        }
        Some(json!({"command": join(&argv), "directories": directories, "receipt": receipt}))
    }
}

pub(crate) fn plan(bytes: &[u8]) -> Result<Value, String> {
    serde_json::from_slice::<Request>(bytes)
        .ok()
        .and_then(|request| request.answer())
        .ok_or_else(|| "Invalid contained authorization plan".to_owned())
}
