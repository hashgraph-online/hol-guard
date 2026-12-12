//! Remove one harness within its own resident request budget.

use std::time::{Duration, Instant};

use serde_json::{json, Map, Value};

use super::{describe, managed_install, managed_install_target::stopped, route, Ctx, Spec};
use crate::hook_removal_sweep::{
    progress::{receipt, valid_stamp, Progress},
    remove_target, HarnessScope,
};
use crate::runner_authority_op::{KindResult, ERR_INVALID};

pub(super) fn run(ctx: &Ctx, fields: &Map<String, Value>) -> KindResult {
    let harness = fields
        .get("harness")
        .and_then(Value::as_str)
        .ok_or(ERR_INVALID)?;
    let spec = describe::spec(harness).ok_or(ERR_INVALID)?;
    let stamp = fields
        .get("stamp")
        .and_then(Value::as_str)
        .ok_or(ERR_INVALID)?;
    if !valid_stamp(stamp) {
        return Err(ERR_INVALID);
    }
    let skip = fields
        .get("skip")
        .and_then(Value::as_array)
        .filter(|items| items.len() <= 1024)
        .ok_or(ERR_INVALID)?
        .iter()
        .map(|item| item.as_str().map(str::to_owned).ok_or(ERR_INVALID))
        .collect::<Result<Vec<_>, _>>()?;
    let directory = ctx
        .absolute(&ctx.guard_home)
        .join("backups")
        .join(format!("hook-removal-{stamp}"));
    let scope = HarnessScope {
        harness: harness.to_owned(),
        home: ctx.absolute(&ctx.home).to_string_lossy().into_owned(),
        workspace: ctx
            .workspace
            .as_ref()
            .map(|path| ctx.absolute(path).to_string_lossy().into_owned()),
    };
    Ok(remove_target(&scope, &directory, &skip, || {
        uninstall(ctx, fields, spec)
    }))
}

/// Advance one harness under the original per-target deadline.
pub(super) fn workflow(ctx: &Ctx, fields: &Map<String, Value>) -> KindResult {
    let state = Progress::decode(fields.get("workflow").cloned().ok_or(ERR_INVALID)?)
        .map_err(|_| ERR_INVALID)?;
    let harness = state.next_harness().ok_or(ERR_INVALID)?;
    if fields.get("harness").and_then(Value::as_str) != Some(harness) {
        return Err(ERR_INVALID);
    }
    let mut target = fields.clone();
    target.remove("workflow");
    let receipt_id = target.remove("workflow_receipt_id");
    target.insert("stamp".to_owned(), json!(state.stamp));
    target.insert("now".to_owned(), json!(state.now));
    target.insert("source".to_owned(), json!(state.source));
    target.insert("skip".to_owned(), json!(state.skip()));
    let claim_started = Instant::now();
    let claim = receipt_id
        .as_ref()
        .map(|id| {
            receipt::claim(
                id.as_str().ok_or(ERR_INVALID)?,
                &state,
                &ctx.absolute(&ctx.guard_home),
                &ctx.absolute(&ctx.home),
                ctx.workspace
                    .as_ref()
                    .map(|workspace| ctx.absolute(workspace))
                    .as_deref(),
            )
        })
        .transpose()?;
    if let Some(wait) = target
        .get("deadline_ms")
        .and_then(Value::as_u64)
        .filter(|_| claim.is_some())
    {
        let remaining = Duration::from_millis(wait)
            .checked_sub(claim_started.elapsed())
            .filter(|duration| !duration.is_zero())
            .ok_or(receipt::UNAVAILABLE)?;
        let millis = u64::try_from(remaining.as_millis()).map_err(|_| ERR_INVALID)?;
        target.insert("deadline_ms".to_owned(), json!(millis));
    }
    let answer = run(ctx, &target)?;
    if let Some(claim) = claim {
        let advanced = state.advance(answer.clone()).map_err(|_| ERR_INVALID)?;
        claim.complete(answer)?;
        Ok(advanced)
    } else {
        state.advance(answer).map_err(|_| ERR_INVALID)
    }
}

fn uninstall(ctx: &Ctx, fields: &Map<String, Value>, spec: &Spec) -> Value {
    if let Some(error) = fields.get("adapter_error").and_then(Value::as_str) {
        return json!({ "adapter_uninstall": "error", "adapter_error": error });
    }
    let mut target = json!({ "harness": spec.harness });
    if spec.harness == "cursor" {
        match route(spec, "install_surface", ctx, &Map::new()) {
            Ok(answer) => target["surface"] = answer["surface"].clone(),
            Err(failure) => return failed(stopped(failure).to_json()["failure"].clone()),
        }
    }
    let mut request = fields.clone();
    request.insert("command".into(), json!("uninstall"));
    request.insert("targets".into(), json!([target]));
    match managed_install::managed(ctx, &request) {
        Ok(answer) if answer["ok"] == true => json!({ "adapter_uninstall": "ok" }),
        Ok(answer) => failed(answer["failure"].clone()),
        Err(error) => json!({ "adapter_uninstall": "error", "adapter_error": error }),
    }
}

fn failed(failure: Value) -> Value {
    json!({ "adapter_uninstall": "error", "adapter_failure": failure })
}
