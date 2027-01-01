//! `ContainedWrapperPlan` - resident op telling the execution sink which
//! wrapper the pre-tool classification peeled.
//!
//! Faithful port of `contained_wrapper.peel_contained_wrapper` and the two
//! sibling-root helpers beside it. The Python copy was a second peel: it had
//! its own lexer, its own sibling-repository rule and its own output-filter
//! grammar, and on Windows it treated every directory as the agent's own
//! because it could not read an owner SID. It therefore accepted checkouts
//! the classifier had refused and handed the sandbox a core no receipt
//! covered, which the sink reported as exit 126. One peel now answers both.

use guard_command::pretool::{contained_wrapper_plan, ContainedOutput, ContainedWrapperPlan};
use guard_contracts::{
    ContainedWrapperPlanRequestV1, ContainedWrapperPlanResultV1, CONTAINED_WRAPPER_PLAN_MAX_BYTES,
    CONTAINED_WRAPPER_PLAN_REQUEST_SCHEMA, CONTAINED_WRAPPER_PLAN_RESULT_SCHEMA,
};
use serde_json::{json, Value};

use crate::package_authority_op::request_digest_with_limit;

pub(crate) fn evaluate_contained_wrapper_plan_request(
    request: &ContainedWrapperPlanRequestV1,
) -> Result<Vec<u8>, String> {
    let request_sha256 = request_digest_with_limit(request, CONTAINED_WRAPPER_PLAN_MAX_BYTES)
        .map_err(|_| "native_contained_wrapper_plan_too_large".to_owned())?;
    let (status, code, payload) = match refusal(request) {
        Some(code) => ("error", code, None),
        None => ("ok", "ok", Some(evaluate(request))),
    };
    crate::encode_response(&ContainedWrapperPlanResultV1 {
        schema: CONTAINED_WRAPPER_PLAN_RESULT_SCHEMA.to_owned(),
        request_id: request.request_id.clone(),
        request_sha256,
        status: status.to_owned(),
        code: code.to_owned(),
        payload,
    })
}

/// The conditions the op refuses rather than answers.
fn refusal(request: &ContainedWrapperPlanRequestV1) -> Option<&'static str> {
    // A request naming another contract is not this op's to answer: the field
    // is the sender's own statement of which request shape it built.
    if request.schema != CONTAINED_WRAPPER_PLAN_REQUEST_SCHEMA {
        return Some("native_contained_wrapper_plan_schema_mismatch");
    }
    // Without a workspace there is no root to peel against, and the sink
    // cannot be told to run a core somewhere the request never named.
    if request.workspace.is_empty() {
        return Some("native_contained_wrapper_plan_missing_workspace");
    }
    None
}

pub(crate) fn evaluate(request: &ContainedWrapperPlanRequestV1) -> Value {
    let plan = contained_wrapper_plan(
        &request.command,
        &request.workspace,
        request.cwd.as_deref(),
        request.home_dir.as_deref(),
        request.project_root_query.as_deref(),
    );
    encode(&plan)
}

/// Read through a group, activation or inline shell before trying a directory
/// or output wrapper. The caller must still authorize each projected command.
pub(crate) fn execution_step(input: &Value) -> Value {
    let Some(text) = input["text"].as_str() else {
        return Value::Null;
    };
    let (Some(workspace), Some(cwd)) = (input["workspace"].as_str(), input["cwd"].as_str()) else {
        return Value::Null;
    };
    let home = input["home"].as_str();
    let Some(target) = guard_command::contained_argv::evaluate("contained_target", input) else {
        return Value::Null;
    };
    if let Some(command) = target["value"].as_str() {
        return json!({"value": {"projected": command}});
    }
    // Preserve the canonical wrapper request limit, including the old
    // launcher's fixed-width request ID. No second dispatch is needed.
    let request = ContainedWrapperPlanRequestV1 {
        schema: CONTAINED_WRAPPER_PLAN_REQUEST_SCHEMA.into(),
        request_id: format!("contained-wrapper-plan-{:032x}", 0_u128),
        command: text.into(),
        workspace: workspace.into(),
        cwd: Some(cwd.into()),
        home_dir: home.map(str::to_owned),
        project_root_query: None,
    };
    if refusal(&request).is_some()
        || request_digest_with_limit(&request, CONTAINED_WRAPPER_PLAN_MAX_BYTES).is_err()
    {
        return Value::Null;
    }
    let reply = evaluate(&request);
    json!({"value": {"refusal": reply["refusal"], "plan": reply["plan"]}})
}

fn encode(plan: &ContainedWrapperPlan) -> Value {
    json!({
        "plan": plan.plan.as_ref().map(|core| json!({
            "core": core.core,
            "directory": core.directory.to_string_lossy(),
            "output": core.output.as_ref().map(encode_output),
        })),
        "refusal": plan.refusal,
        "anchored_sibling_root": plan
            .anchored_sibling_root
            .as_ref()
            .map(|root| root.to_string_lossy()),
        "nested_project": plan.nested_project.as_ref().map(|root| root.to_string_lossy()),
        "project_root": plan.project_root.as_ref().map(|root| root.to_string_lossy()),
        "worktree_add": plan.worktree_add.as_ref().map(|chain| json!({
            "add": chain.add,
            "entered": chain.entered,
            "checkout": chain.checkout.as_ref().map(|path| path.to_string_lossy()),
        })),
    })
}

pub(crate) fn encode_output(output: &ContainedOutput) -> Value {
    json!({
        "kind": output.kind,
        "count": output.count,
        "merge_stderr": output.merge_stderr,
        "status_label": output.status_label,
        "status_from_core": output.status_from_core,
        "success_label": output.success_label,
        "failure_label": output.failure_label,
        "stages": output.stages,
        "file": output.file.as_ref().map(|file| file.to_string_lossy().into_owned()),
    })
}

#[cfg(test)]
#[path = "contained_wrapper_plan_op_tests.rs"]
mod tests;

/// Status before any trailing echo, after the final filter has run.
pub(crate) fn status(kind: &str, exit_code: i32, chain: Option<i32>) -> i32 {
    match kind {
        "pipe" => chain.unwrap_or(0),
        "head" | "tail" => 0,
        _ => exit_code,
    }
}

#[derive(serde::Deserialize)]
pub(crate) struct Report<'a> {
    pub(crate) kind: &'a str,
    pub(crate) exit_code: i32,
    pub(crate) chain: Option<i32>,
    pub(crate) status_label: Option<&'a str>,
    pub(crate) status_from_core: bool,
    pub(crate) success_label: Option<&'a str>,
    pub(crate) failure_label: Option<&'a str>,
}

impl Report<'_> {
    /// Return the last pipeline status and the line printed by a reached echo.
    pub(crate) fn finish(&self) -> (i32, Option<String>) {
        let ended = status(self.kind, self.exit_code, self.chain);
        let line = if let Some(label) = self.status_label {
            let printed = if self.status_from_core {
                self.exit_code
            } else {
                ended
            };
            Some(format!("{label}{printed}\n"))
        } else {
            let arm = if ended == 0 {
                self.success_label
            } else {
                self.failure_label
            };
            arm.map(|label| format!("{label}\n"))
        };
        (ended, line)
    }
}

pub(crate) fn report(input: &Value) -> Option<Value> {
    use serde::Deserialize;
    let report = Report::deserialize(input).ok()?;
    if !matches!(report.kind, "all" | "head" | "tail" | "pipe") {
        return None;
    }
    let (ended, line) = report.finish();
    Some(json!({"ended":ended, "line":line, "status":if line.is_some() {0} else {ended}}))
}
