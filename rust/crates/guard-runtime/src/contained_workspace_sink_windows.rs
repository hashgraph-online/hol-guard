//! Guard's own sink for a list that runs whole in one private copy on Windows.
//!
//! The hook hands a workspace sandbox here instead of to Guard's Python
//! program, so a list the box runs starts without one. Every check stays: the
//! request is claimed once and held to its digest and folder, the live
//! resident authorizes the call before planning and again after it, and the
//! box plans the text a third time and holds it to the plan it was shown. A
//! script that only reads the project runs here too, under the checks
//! `readonly` lists. A list the box does not run is handed on to Guard's
//! Python sink before any of it starts: the snapshot names that sink, under
//! the same digest as the call itself.

use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use guard_command::contained_expectation::{same_chain, workspace_chain, workspace_receipt};
use guard_command::contained_stage_clock::{self as clock, Stage};
use serde_json::{json, Map, Value};

#[path = "contained_workspace_sink_call.rs"]
mod call;
#[path = "contained_workspace_sink_causes.rs"]
mod causes;
#[path = "contained_workspace_sink_daemon.rs"]
mod daemon;
#[path = "contained_workspace_sink_failure_record.rs"]
mod failure_record;
#[path = "contained_workspace_sink_windows_other.rs"]
mod other;
// The reading every sink shares; this one runs only a program on its own.
#[allow(dead_code)]
#[path = "contained_readonly_program.rs"]
mod program;
#[path = "contained_workspace_sink_windows_readonly.rs"]
mod readonly;
#[cfg(test)]
#[path = "contained_workspace_sink_windows_tests.rs"]
mod tests;

pub(crate) use call::Failure;
use call::{path_text, Arguments, Authority, Outcome};
pub(crate) use failure_record::run;

pub(crate) const SINK_COMMAND: &str = "contained-workspace-sink";
const RUN_TIMEOUT_SECONDS: u64 = 30 * 60;
const TIMED_OUT: i32 = 124;
/// How long the process waits for its last message to be read.
const LAST_WORDS: Duration = Duration::from_secs(1);
/// Why a list goes to Guard's other sink. Nothing of it has started.
const NOT_BOXED: &str = "receipt_not_boxed";
const INVALID_PLAN: &str = "Invalid workspace sandbox plan.";
const SANDBOX_UNAVAILABLE: &str = "pytest_restricted_sandbox_unavailable";
const NATIVE_BUDGET_MILLISECONDS: u64 = 30_000;
const NOT_AUTHORIZED_AGAIN: &str = "Guard could not re-authorize this workspace sandbox execution.";

/// What the sink's record asks of a run: whether anything of it started.
mod process {
    use super::{AtomicBool, Ordering};

    pub(super) struct Signals {
        launched: AtomicBool,
        /// How long the list may run.
        pub(super) run_seconds: u64,
    }

    impl Signals {
        pub(super) fn install() -> Self {
            Self {
                launched: AtomicBool::new(false),
                run_seconds: super::RUN_TIMEOUT_SECONDS,
            }
        }

        pub(super) fn launching(&self) {
            self.launched.store(true, Ordering::SeqCst);
        }

        pub(super) fn launched(&self) -> bool {
            self.launched.load(Ordering::SeqCst)
        }

        /// No Windows sandbox logs its denials under a run's tag.
        pub(super) fn tagged(&self) -> bool {
            false
        }
    }
}

fn sink(
    arguments: &Arguments,
    cli: bool,
    signals: &process::Signals,
    seen: &mut failure_record::Seen,
) -> Outcome<i32> {
    if cli {
        // Only the macOS and Linux CLI attaches the channel that flag names.
        return Err(Failure::unauthorized_at("cli_publisher_unavailable"));
    }
    let workspace = std::fs::canonicalize(&arguments.workspace)
        .ok()
        .filter(|path| path.is_dir())
        .ok_or_else(|| Failure::unauthorized_at("workspace_not_a_folder"))?;
    let launched_in = std::env::current_dir().and_then(std::fs::canonicalize);
    if launched_in.ok().as_ref() != Some(&workspace) {
        return Err(Failure::unauthorized_at("request_digest_or_workspace"));
    }
    let (payload, other) = crate::contained_test_request::claim(
        &arguments.request_file,
        &arguments.request_sha256,
        &workspace,
    )
    .ok_or_else(|| Failure::unauthorized_at("request_unreadable"))?;
    // The resident and the planner name a folder without the `\\?\` prefix.
    let named = crate::windows_readonly::canonical(&workspace)
        .ok_or_else(|| Failure::unauthorized_at("workspace_not_a_folder"))?;
    let authority = Authority::new(
        arguments,
        path_text(&named)?,
        seen.run.as_ref().map(|run| run.run_id.clone()),
    );
    seen.payload = Some(payload.clone());
    let ran = authority
        .authorize(&payload)
        .ok_or_else(|| Failure::unauthorized_at("first_authorize"))
        .and_then(|receipt| match readonly::route(&receipt) {
            Some(route) => readonly::run(&payload, &authority, &receipt, route, signals, seen),
            None => boxed(&payload, &authority, &receipt, signals, seen),
        });
    seen.diagnosis = authority.diagnosis();
    match (ran, other) {
        (Err(failure), Some(other)) if failure.site == Some(NOT_BOXED) => {
            // Guard's other sink keeps its own record of the run it starts.
            if let Some(run) = seen.run.take().filter(|_| seen.run_saved) {
                failure_record::forget(arguments, &run);
            }
            other::run(arguments, &payload, &other)
        }
        (ran, _) => ran,
    }
}

/// Plan the list, ask again, then run it in the box in this process.
fn boxed(
    payload: &Map<String, Value>,
    authority: &Authority<'_>,
    receipt: &Map<String, Value>,
    signals: &process::Signals,
    seen: &mut failure_record::Seen,
) -> Outcome<i32> {
    let elsewhere = || Failure::unauthorized_at(NOT_BOXED);
    let whole = boxed_only(receipt).ok_or_else(elsewhere)?;
    seen.kind = failure_record::kind(receipt);
    let arguments = authority.arguments;
    failure_record::started(arguments, seen);
    let command = payload
        .get("tool_input")
        .and_then(|input| input.get("command"))
        .and_then(Value::as_str)
        .ok_or_else(|| Failure::invalid("Invalid workspace sandbox request."))?;
    let input = json!({
        "text": command,
        "workspace": authority.workspace,
        "home": path_text(&arguments.home)?,
        "guard_home": path_text(&arguments.guard_home)?,
        "harness": arguments.harness,
        "timeout_seconds": signals.run_seconds,
        "search_path": crate::windows_box::search_path(),
        "boxed": whole,
    });
    let planned = clock::time(Stage::Profile, || crate::windows_workspace::prepare(&input));
    if !whole && planned["value"]["box"].is_null() {
        // Only Guard's other sink steps a list on the live folder, or reads
        // the text as one of its other routes.
        return Err(elsewhere());
    }
    let (argv, bound) = launch(&planned)?;
    // A second receipt taken after planning must still bind the same evidence.
    let second = authority
        .authorize_as(Stage::SinkReceipt, payload)
        .filter(workspace_receipt)
        .ok_or_else(|| Failure::invalid(NOT_AUTHORIZED_AGAIN))?;
    if !same_chain(&second, receipt) {
        return Err(Failure::invalid(
            "The command evidence changed before launch.",
        ));
    }
    stop_after(bound)?;
    let ended = crate::windows_box::run_here(&argv);
    if ended.started {
        signals.launching();
    } else if let Some(run) = seen.run.take() {
        // The box told the agent and recorded why; nothing of the list ran.
        failure_record::forget(arguments, &run);
    }
    Ok(ended.status)
}

/// Whether the list runs in the box or not at all, or `None` for a receipt
/// this sink never runs. The hook sends a list here on a receipt that says so,
/// but one whose check ran out of time there may have finished since and name
/// the ordinary sandbox, which the box serves as well.
fn boxed_only(receipt: &Map<String, Value>) -> Option<bool> {
    match workspace_chain(receipt) {
        Some("boxed") => Some(true),
        Some("sandbox") => Some(false),
        _ => None,
    }
}

/// The box's own arguments and how long the whole list may take, or the
/// reason the planner gave.
fn launch(planned: &Value) -> Outcome<(Vec<String>, u64)> {
    let text = |name: &str| planned.get(name).and_then(Value::as_str);
    if let (Some(reason), Some(message)) = (text("reason_code"), text("message")) {
        return Err(Failure::new(reason, message));
    }
    let entry = &planned["value"]["box"];
    let argv = entry["argv"]
        .as_array()
        .and_then(|argv| {
            argv.iter()
                .skip(1)
                .map(|part| part.as_str().map(str::to_owned))
                .collect::<Option<Vec<_>>>()
        })
        .filter(|argv| crate::windows_box::is_command(argv));
    argv.zip(entry["timeout_seconds"].as_u64())
        .ok_or_else(|| Failure::invalid(INVALID_PLAN))
}

/// End this process, and with it every sandboxed one, once the list has run
/// for `seconds`. Each belongs to a job that closes with this process.
fn stop_after(seconds: u64) -> Outcome<()> {
    std::thread::Builder::new()
        .name("contained-sink-deadline".to_owned())
        .spawn(move || {
            std::thread::sleep(Duration::from_secs(seconds));
            // A harness that stopped reading must not hold the deadline back.
            let told = std::thread::Builder::new().spawn(move || {
                let _ = writeln!(
                    std::io::stderr(),
                    "pytest_restricted_timeout: Restricted pytest exceeded its {seconds}-second execution deadline."
                );
            });
            let until = Instant::now() + LAST_WORDS;
            while told.as_ref().is_ok_and(|told| !told.is_finished()) && Instant::now() < until {
                std::thread::sleep(Duration::from_millis(10));
            }
            std::process::exit(TIMED_OUT);
        })
        .map(drop)
        .map_err(|_| Failure::invalid("HOL Guard could not keep this command's time limit."))
}

/// Whether this sink takes the call `response` answers: a workspace sandbox
/// started in the workspace itself, which the box runs or Guard's other sink
/// is handed, or a read-only script that is the whole command.
pub(crate) fn runs(
    response: &Value,
    original: &Map<String, Value>,
    workspace: &str,
    home: &str,
) -> bool {
    let (Some(receipt), Some(command)) = (
        response.as_object(),
        original.get("command").and_then(Value::as_str),
    ) else {
        return false;
    };
    !original.contains_key("cwd")
        && Path::new(workspace).is_dir()
        && (boxed_only(receipt).is_some()
            || (readonly::route(receipt).is_some()
                && readonly::direct(command, workspace, home).is_some()))
}

/// Native authority's answer to `operation`, as Guard's other sink reads it.
/// The shared `program` reader asks through this.
fn native(operation: &str, mut input: Value) -> Outcome<Value> {
    input["search_path"] = Value::String(crate::windows_box::search_path());
    let budget = crate::request_context_op::Budget::sink_milliseconds(NATIVE_BUDGET_MILLISECONDS);
    crate::restricted_pytest_op::evaluate(operation, &input, &budget)
        .map_err(unavailable)?
        .get_mut("value")
        .map(Value::take)
        .ok_or_else(|| unavailable("invalid_reply"))
}

fn unavailable(code: &str) -> Failure {
    Failure::new(
        SANDBOX_UNAVAILABLE,
        format!("Native restricted execution preparation is unavailable ({code}); execution was not started."),
    )
}
