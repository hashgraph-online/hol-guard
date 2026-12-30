//! `live_hook_verification`: whether each active managed install's live hooks
//! still intercept Guard's boundary.
//!
//! The question has one answer per harness, and which proof settles it is the
//! runtime's: Codex and Cursor read their live hook registration, Grok its hook
//! files and managed config, and every other harness the artifact proof its
//! install recorded. An install whose proof cannot be read says nothing, so
//! the map leaves it out and a caller treats it as unproven, not as unprotected.

use serde_json::{json, Map, Value};

use super::{
    claude, codex_live_read, describe, grok_protection_checks, proof, route, Ctx, Failure, Step,
};

pub(super) fn handles(op: &str) -> bool {
    op == "live_hook_verification"
}

/// The request names the store's installs (`harness`, `active`, `manifest`)
/// and, when one is Codex, the launch facts its live read needs as `codex`.
pub(super) fn dispatch(ctx: &Ctx, fields: &Map<String, Value>) -> Step<Value> {
    let installs = fields
        .get("managed_installs")
        .and_then(Value::as_array)
        .ok_or(super::Failure::Invalid)?;
    let codex = fields
        .get("codex")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    let repair = fields
        .get("repair_context")
        .map(|context| Ctx::parse(Some(context)).map_err(|_| Failure::Invalid))
        .transpose()?;
    if repair
        .as_ref()
        .is_some_and(|repair| repair.resolved(&repair.guard_home) != ctx.resolved(&ctx.guard_home))
    {
        return Err(Failure::Invalid);
    }
    let mut extension = Map::new();
    if let Some(runtime) = fields.get("runtime") {
        extension.insert("runtime".to_owned(), runtime.clone());
    }
    let mut verified = Map::new();
    for install in installs {
        let Some(harness) = install.get("harness").and_then(Value::as_str) else {
            continue;
        };
        if install.get("active") != Some(&Value::Bool(true)) {
            continue;
        }
        let proof = match &repair {
            Some(repair) => repair_readiness(ctx, repair, harness, install, &codex, &extension),
            None => proven(ctx, harness, install, &codex),
        };
        if let Some(proven) = proof {
            verified.insert(harness.to_owned(), Value::Bool(proven));
        }
    }
    Ok(json!({ "verified": verified }))
}

fn proven(ctx: &Ctx, harness: &str, install: &Value, codex: &Map<String, Value>) -> Option<bool> {
    match harness {
        // A Codex read that fails proves nothing about interception.
        "codex" => Some(
            asked(ctx, "codex", "runtime_hooks_verified", codex)
                .is_some_and(|answer| answer.get("verified") == Some(&Value::Bool(true))),
        ),
        "cursor" => asked(ctx, "cursor", "health", &Map::new())?
            .get("verified")?
            .as_bool(),
        "grok" => grok_protection_checks::dispatch("grok_hooks_verified", ctx)
            .ok()?
            .get("verified")?
            .as_bool(),
        // Claude Code's settings.json is shared with the user and other tools,
        // so unrelated edits must not degrade health while Guard's hooks stay
        // intact and disableAllHooks is not true. Other recorded files keep
        // the whole-file SHA-256 check.
        "claude-code" => {
            let shared = crate::transition_files::resolve_lenient(
                &ctx.absolute(&claude::settings_path(ctx)),
            );
            let verified = proof::verify_except(
                ctx,
                install.get("manifest").unwrap_or(&Value::Null),
                |path| (path == shared).then(|| claude::hooks_intact(ctx, path)),
            );
            Some(verified == Some(true))
        }
        _ => {
            Some(proof::verify(ctx, install.get("manifest").unwrap_or(&Value::Null)) == Some(true))
        }
    }
}

fn asked(ctx: &Ctx, harness: &str, op: &str, fields: &Map<String, Value>) -> Option<Value> {
    route(describe::spec(harness)?, op, ctx, fields).ok()
}

/// Compute the readiness used for repair. Grok also requires its managed
/// permission rules. A Pi-family proof can verify an older rendered
/// extension, so verify the current rendering before leaving it in place.
pub(super) fn repair_readiness(
    verification: &Ctx,
    repair: &Ctx,
    harness: &str,
    install: &Value,
    codex: &Map<String, Value>,
    extension: &Map<String, Value>,
) -> Option<bool> {
    let context = || {
        let mut context = repair.clone();
        context.workspace = install["workspace"].as_str().map(std::path::PathBuf::from);
        context
    };
    if harness == "grok" {
        return grok_protection_checks::dispatch("grok_hooks_ready", &context())
            .ok()?
            .get("ready")?
            .as_bool();
    }
    if harness == "codex" && codex_live_read::stopping_hooks_outdated(verification) {
        return Some(false);
    }
    let verified = proven(verification, harness, install, codex)?;
    if verified && matches!(harness, "pi" | "omp") {
        return Some(
            asked(&context(), harness, "extension_current", extension)
                .is_some_and(|answer| answer["current"] == true),
        );
    }
    Some(verified)
}
