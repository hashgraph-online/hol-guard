//! A project's own Python or Node script, or an inline one, run read-only in
//! this process on Windows.
//!
//! It asks what Guard's other Windows sink asks, in the same order: the
//! receipt for the call, a plan, that receipt again, and the receipt of the
//! program the plan resolved. Only when every answer names the same read-only
//! sandbox does anything start. Any other answer, and any shape this does not
//! read, goes to that sink, which decides the call from the beginning.

use std::cell::Cell;

use guard_command::contained_program_kind::Kind;
use guard_command::pretool::{contained_wrapper_plan, generic::contained_target, PathContext};
use serde_json::{json, Map, Value};

use super::call::{path_text, Authority, Failure, Outcome};
use super::{failure_record, native, process, program, stop_after, NOT_BOXED};
use crate::windows_box::Shown;
use crate::windows_readonly::{self, NODE_PROFILE, PROFILE};
use guard_command::contained_stage_clock::{self as clock, Stage};

/// A reason the resident gives and the read-only sandbox it requires.
pub(super) type Route = (&'static str, &'static str);

const ROUTES: [Route; 3] = [
    ("native_python_eval_readonly_containment_required", PROFILE),
    (
        "native_node_eval_readonly_containment_required",
        NODE_PROFILE,
    ),
    (
        "native_bun_eval_readonly_containment_required",
        NODE_PROFILE,
    ),
];

/// The read-only sandbox `receipt` requires: a live denial, never an answer
/// that only watches.
pub(super) fn route(receipt: &Map<String, Value>) -> Option<Route> {
    let text = |name: &str| receipt.get(name).and_then(Value::as_str);
    if text("decision") != Some("deny")
        || text("policy_action") != Some("sandbox-required")
        || !matches!(receipt.get("observe_mode"), None | Some(Value::Bool(false)))
    {
        return None;
    }
    ROUTES.into_iter().find(|(reason, profile)| {
        text("reason_code") == Some(reason) && text("required_execution_profile") == Some(profile)
    })
}

/// How long copying the project may take on top of the program's own limit.
const COPY_SECONDS: u64 = 60;

/// The program `command` starts when it is that program and nothing else: no
/// folder change, setting, time limit, launcher, redirect, filter or second
/// command.
pub(super) fn direct(command: &str, workspace: &str, home: &str) -> Option<Vec<String>> {
    let wrapped = contained_wrapper_plan(command, workspace, None, Some(home), None);
    if wrapped.plan.is_some()
        || wrapped.refusal.is_some()
        || wrapped.worktree_add.is_some()
        || wrapped.anchored_sibling_root.is_some()
        || wrapped.nested_project.is_some()
    {
        return None;
    }
    let context = PathContext {
        home_dir: Some(home),
        cwd: Some(workspace),
        ..Default::default()
    };
    if contained_target(command, context).is_some() {
        return None;
    }
    let (argv, None, Kind::Eval) = program::plain_program(command)? else {
        return None;
    };
    // The reader takes `nohup`, `timeout 0` and their like off the front.
    let words = native("command_words", json!({ "command_text": command })).ok()?;
    (words == json!(argv)).then_some(argv)
}

/// Run the read-only call `route` names for `payload`.
pub(super) fn run(
    payload: &Map<String, Value>,
    authority: &Authority<'_>,
    receipt: &Map<String, Value>,
    route: Route,
    signals: &process::Signals,
    seen: &mut failure_record::Seen,
) -> Outcome<i32> {
    let elsewhere = || Failure::unauthorized_at(NOT_BOXED);
    let arguments = authority.arguments;
    let input = payload.get("tool_input").and_then(Value::as_object);
    let argv = input
        .filter(|input| !input.contains_key("cwd"))
        .and_then(|input| input.get("command"))
        .and_then(Value::as_str)
        .and_then(|command| {
            let home = path_text(&arguments.home).ok()?;
            direct(command, &authority.workspace, &home)
        })
        .ok_or_else(elsewhere)?;
    let launch = authorized(
        payload,
        &argv,
        &authority.workspace,
        &crate::windows_box::search_path(),
        route,
        signals.run_seconds,
        |asked| authority.authorize_as(Stage::SinkReceipt, asked),
    )
    .ok_or_else(elsewhere)?;
    seen.kind = failure_record::kind(receipt);
    failure_record::started(arguments, seen);
    // The runner times the program itself, once the project is copied, and
    // reports what it printed. This only ends a run that never got there.
    stop_after(signals.run_seconds.saturating_add(COPY_SECONDS))?;
    let started = Cell::new(false);
    let ended = windows_readonly::launch_to(
        &launch,
        &mut Shown::new(std::io::stdout()),
        &mut Shown::new(std::io::stderr()),
        &started,
    );
    if started.get() {
        signals.launching();
    }
    // That sink's runner ends with this code when it cannot start a run.
    ended.map_err(|error| Failure::with_exit(&error.reason_code, error.message, 2))
}

/// The runner's arguments for `argv`, once `ask` has named the sandbox again
/// for the call as it was sent, after planning, and for the program the plan
/// resolved.
fn authorized(
    payload: &Map<String, Value>,
    argv: &[String],
    workspace: &str,
    search_path: &str,
    expected: Route,
    seconds: u64,
    mut ask: impl FnMut(&Map<String, Value>) -> Option<Map<String, Value>>,
) -> Option<Vec<String>> {
    let planned = clock::time(Stage::Profile, || {
        windows_readonly::prepare_inline(&json!({
            "command": argv,
            "workspace": workspace,
            "cwd": workspace,
            "search_path": search_path,
        }))
    });
    let (resolved, launch) = launch(&planned, expected, seconds)?;
    [payload.clone(), with_command(payload, &resolved)]
        .iter()
        .all(|asked| ask(asked).and_then(|receipt| route(&receipt)) == Some(expected))
        .then_some(launch)
}

/// The resolved program and the runner's own arguments, when the plan is for
/// the sandbox `route` requires.
fn launch(planned: &Value, route: Route, seconds: u64) -> Option<(Vec<String>, Vec<String>)> {
    let plan = &planned["value"];
    let text = |name: &str| plan[name].as_str().map(str::to_owned);
    if plan["profile_version"] != route.1 || plan["backend"] != windows_readonly::BACKEND {
        return None;
    }
    let command: Vec<String> = serde_json::from_value(plan["command"].clone()).ok()?;
    if command.is_empty() {
        return None;
    }
    let mut launch = vec![
        windows_readonly::COMMAND.to_owned(),
        "--workspace".to_owned(),
        text("workspace")?,
        "--cwd".to_owned(),
        text("cwd")?,
        "--timeout-seconds".to_owned(),
        seconds.to_string(),
    ];
    if route.1 == NODE_PROFILE {
        launch.extend(["--profile".to_owned(), NODE_PROFILE.to_owned()]);
    }
    launch.push("--".to_owned());
    launch.extend(command.iter().cloned());
    Some((command, launch))
}

/// `payload` asking about `command` instead, as the other sink spells it.
fn with_command(payload: &Map<String, Value>, command: &[String]) -> Map<String, Value> {
    let command = guard_command::contained_argv::planned_route_argv(command);
    let mut asked = payload.clone();
    if let Some(Value::Object(input)) = asked.get_mut("tool_input") {
        input.insert(
            "command".to_owned(),
            Value::String(crate::mcp_proxy_shlex::join(&command)),
        );
    }
    asked
}

#[cfg(test)]
#[path = "contained_workspace_sink_windows_readonly_tests.rs"]
mod tests;
