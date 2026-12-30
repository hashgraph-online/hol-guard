//! SessionStart compatibility entry for old installed Claude hook argv.

use std::fs;
use std::path::Path;
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use super::{ensure, ensure_of, launcher_environment, records, retire::Deadline, Request};
use crate::daemon_edge::standalone::LaunchConfig;
use crate::harness_adapter::claude_session_start_owned::{launch_context, Prepared};

pub(crate) const FEATURE: &str = "claude-session-start-managed-v1";
pub(super) const OP: &str = "claude_session_start";

pub(crate) const REFRESH_LIMIT: Duration = Duration::from_secs(5);
const COMPLETED: &str = "completed";
const OUTPUT: &str = "output";

fn defer() -> Value {
    json!({"status": "compatibility"})
}

/// Only a definite refusal before preparation or an exact defer reply can
/// authorize the legacy starter. A missing reply after preparation is final.
pub(crate) fn launch_plan() -> Value {
    json!({
        "operation": OP, "feature": FEATURE, "defer": defer(),
        "completed": {"status": COMPLETED}, "output": OUTPUT,
        "unconfirmed": "Guard did not confirm the managed Claude SessionStart result.",
        "handoff": ["$defer", [true], "legacy",
            ["$missing", [true], ["$prepared", [false], "legacy", null],
            ["$completed", [true], "deliver", null]]],
    })
}

pub(super) fn answer(request: &Request, caller: &super::host::Caller, budget: Deadline) -> Value {
    let refuse = || json!({"error": "Guard could not authenticate the Claude SessionStart daemon launch. Run `hol-guard repair`.", "kind": "runtime"});
    let Some(deadline) = budget.0 else {
        return refuse();
    };
    let Some(current) = request.launch.get("state").and_then(Value::as_object) else {
        return refuse();
    };
    if request.executable.is_some()
        || request.start_lock_held
        || request.preferred_port.is_some()
        || request.wake.is_some()
        || records::int(current, "compatibility_version") != Some(ensure::COMPATIBILITY_VERSION)
        || records::text(&request.launch, "guard_home").map(Path::new) != Some(&caller.guard_home)
        || !serde_json::to_vec(&request.launch)
            .is_ok_and(|line| LaunchConfig::parse(&line).is_some())
        || !serve_matches(request, deadline)
        || budget.passed()
    {
        return refuse();
    }
    let Some(ctx) = launch_context(
        &caller.guard_home,
        caller.frozen_runtime,
        &request.args,
        current,
        deadline,
    ) else {
        return refuse();
    };
    let Ok(environment) = launcher_environment::resolve(request, caller) else {
        return refuse();
    };
    if budget.passed() {
        return refuse();
    }
    // The caller may reuse the preparation on this reply, so prove it before
    // deferring a settings shape or a manager-compatible peer.
    let Some(prepared) = Prepared::new(ctx, caller.frozen_runtime, &request.args) else {
        return defer();
    };
    if budget.passed() {
        return refuse();
    }
    let launch = ensure_of(request, &environment);
    let url = match ensure::ensure_for_claude(caller, &launch, budget) {
        Ok(Some(url)) => url,
        Ok(None) => return defer(),
        Err(failure) => return failure.reply(),
    };
    let refresh_deadline = deadline.min(Instant::now() + REFRESH_LIMIT);
    match prepared.publish(&url, refresh_deadline) {
        Some(output) => json!({"status": COMPLETED, (OUTPUT): output}),
        None => {
            json!({"error": "Guard could not verify and refresh the managed Claude hooks. Run `hol-guard repair`.", "kind": "runtime"})
        }
    }
}

fn serve_matches(request: &Request, deadline: Instant) -> bool {
    let Some(serve) = request.serve_executable.as_deref().map(Path::new) else {
        return false;
    };
    let Some(runtime) = request
        .args
        .get("context")
        .and_then(|ctx| ctx.pointer("/caller/native_runtime"))
        .and_then(Value::as_object)
    else {
        return false;
    };
    let Some(runtime_path) = records::text(runtime, "path").map(Path::new) else {
        return false;
    };
    let Some(features) = runtime.get("features").and_then(Value::as_array) else {
        return false;
    };
    if [
        "claude-hook-bridge-v1",
        crate::claude_session_start::SESSION_START_FEATURE,
    ]
    .iter()
    .any(|name| {
        !features
            .iter()
            .any(|feature| feature.as_str() == Some(*name))
    }) {
        return false;
    }
    let Some(running) = std::env::current_exe()
        .ok()
        .and_then(|path| fs::canonicalize(path).ok())
    else {
        return false;
    };
    if !serve.is_absolute()
        || !runtime_path.is_absolute()
        || fs::canonicalize(runtime_path).ok().as_ref() != Some(&running)
    {
        return false;
    }
    if fs::canonicalize(serve).ok().as_ref() == Some(&running) {
        return true;
    }
    // A onefile launcher runs the manager out of its bundle but starts the
    // detached daemon from the durable, content-addressed copy of those bytes.
    request.frozen_runtime
        && records::text(runtime, "sha256").is_some_and(|digest| {
            serve
                == request
                    .guard_home
                    .join("native-runtime")
                    .join(digest)
                    .join(running.file_name().unwrap_or_default())
                && crate::transition_files::frozen_executable_dependency(serve, digest, deadline)
                    .is_ok()
        })
}
