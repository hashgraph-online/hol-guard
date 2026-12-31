//! A call whose core sits behind a wrapper: a leading `cd`, a trailing
//! `2>&1`, an output filter chain or a `; echo "<label>$?"` status echo.
//!
//! Guard's own sink asks native authority to peel the wrapper, then: a
//! wrapper it refuses runs whole, and only in the workspace sandbox; a
//! peeled call must carry a contained receipt, and runs from the root of
//! the workspace or of the sibling repository its directory lies in. When
//! that directory is below the root and the receipt is the workspace
//! sandbox's, the sandbox runs the text whole from the root. Otherwise the
//! core is asked about again from its directory and run with its output
//! redirected and filtered as the wrapper spells, and the echo prints the
//! status the shell would have. A call's own `cwd` argument is settled first
//! (`directory`), then a trailing group or a virtualenv activation is
//! projected, as the pre-tool pass projected it. This replays those
//! steps for a core run from the root itself; Guard's own sink also runs a
//! read-only core from below it, which the edge keeps there.

use guard_command::pretool::{contained_wrapper_plan, ContainedOutput, ContainedWrapperCore};

use super::*;

/// What native authority's peel says of a call.
enum Peel {
    /// Nothing is wrapped.
    Bare,
    /// A wrapper the sink does not peel.
    Refused,
    /// The core, and the project inside the workspace its `cd` enters.
    Wrapped(Box<ContainedWrapperCore>, Option<PathBuf>),
}

/// Run the call `receipt` authorized for `payload` from `workspace`.
pub(super) fn contained(
    payload: &Map<String, Value>,
    workspace: &Path,
    authority: &Authority<'_>,
    receipt: &Map<String, Value>,
    signals: &process::Signals,
) -> Outcome<i32> {
    let input = payload.get("tool_input").and_then(Value::as_object);
    if input.is_some_and(|input| input.contains_key("cwd")) {
        return directory::contained(payload, workspace, authority, receipt, signals);
    }
    // The write runs before anything is peeled off the text that follows it.
    if workspace_chain(receipt) == Some("written") {
        return written::run(payload, workspace, authority, receipt, signals);
    }
    if let Some(projected) = projected(payload, workspace, &authority.arguments.home) {
        // A trailing group runs the list inside it, and a virtualenv
        // activation hands its verdict to the command after it, so the
        // pre-tool pass answered for that command. The call as issued must
        // carry the receipt; the projected text is then asked about on its
        // own and run as that call.
        if !contained_receipt(receipt) {
            return Err(Failure::unauthorized_at("wrapper_no_receipt"));
        }
        let asked = with_text(payload, &projected);
        let receipt = authority
            .authorize(&asked)
            .ok_or_else(|| Failure::unauthorized_at("wrapper_projected_authorize"))?;
        return contained(&asked, workspace, authority, &receipt, signals);
    }
    match peel(payload, workspace, &authority.arguments.home) {
        Peel::Wrapped(peeled, nested) => {
            let from = (&*peeled, nested.as_deref());
            wrapped(payload, workspace, authority, receipt, from, signals)
        }
        Peel::Refused if !receipt_matches(receipt) => {
            Err(Failure::unauthorized_at("wrapper_refused_unmatched"))
        }
        Peel::Bare | Peel::Refused => plain(payload, workspace, authority, receipt, signals),
    }
}

/// The command a trailing group or a virtualenv activation in `payload`
/// projects to, read from `workspace` as the pre-tool pass reads it.
fn projected(payload: &Map<String, Value>, workspace: &Path, home: &Path) -> Option<String> {
    let input = payload.get("tool_input")?.as_object()?;
    let context = guard_command::pretool::PathContext {
        home_dir: Some(home.to_str()?),
        cwd: Some(workspace.to_str()?),
        ..Default::default()
    };
    guard_command::pretool::generic::contained_target(input.get("command")?.as_str()?, context)
}

/// `payload` with `command` in place of its own text.
pub(super) fn with_text(payload: &Map<String, Value>, command: &str) -> Map<String, Value> {
    let mut asked = payload.clone();
    if let Some(Value::Object(input)) = asked.get_mut("tool_input") {
        input.insert("command".to_owned(), Value::String(command.to_owned()));
    }
    asked
}

fn peel(payload: &Map<String, Value>, workspace: &Path, home: &Path) -> Peel {
    let Some(command) = payload
        .get("tool_input")
        .and_then(|input| input.get("command"))
        .and_then(Value::as_str)
    else {
        return Peel::Bare;
    };
    let (Some(workspace), Some(home)) = (workspace.to_str(), home.to_str()) else {
        return Peel::Refused;
    };
    let plan = contained_wrapper_plan(command, workspace, None, Some(home), None);
    match (plan.refusal, plan.plan) {
        (Some(_), _) => Peel::Refused,
        (None, Some(peeled)) => Peel::Wrapped(Box::new(peeled), plan.nested_project),
        (None, None) => Peel::Bare,
    }
}

/// A call with nothing peeled: a read-only run, or the workspace sandbox
/// from the workspace or the sibling repository it is anchored in.
fn plain(
    payload: &Map<String, Value>,
    workspace: &Path,
    authority: &Authority<'_>,
    receipt: &Map<String, Value>,
    signals: &process::Signals,
) -> Outcome<i32> {
    if let Some(route) = readonly::readonly_route(receipt) {
        return readonly::run(None, payload, workspace, authority, route, signals);
    }
    if !receipt_matches(receipt) {
        return Err(Failure::unauthorized_at("plain_receipt_mismatch"));
    }
    let root = sibling_root(payload, &authority.workspace, &authority.arguments.home);
    let root = root.unwrap_or_else(|| workspace.to_path_buf());
    run_workspace_contained(payload, &root, authority, receipt, signals)
}

fn wrapped(
    payload: &Map<String, Value>,
    workspace: &Path,
    authority: &Authority<'_>,
    receipt: &Map<String, Value>,
    (peeled, nested): (&ContainedWrapperCore, Option<&Path>),
    signals: &process::Signals,
) -> Outcome<i32> {
    if !contained_receipt(receipt) {
        return Err(Failure::unauthorized_at("peeled_no_receipt"));
    }
    let home = authority.arguments.home.to_str();
    let Some((root, at_root)) =
        home.and_then(|home| rooted(&peeled.directory, workspace, home, nested))
    else {
        // A `cd` into no workspace or repository has no root to run the core
        // from, so the text runs whole in the box, as issued.
        let arguments = &authority.arguments;
        if unrooted_runs_whole(receipt, &arguments.guard_home, &arguments.harness) {
            return run_workspace_contained(payload, workspace, authority, receipt, signals);
        }
        return Err(Failure::unauthorized_at("peeled_authorize"));
    };
    if !at_root {
        // The workspace sandbox starts only at its root, where the resident
        // classified the whole text, so the `cd` runs inside it as issued.
        if receipt_matches(receipt) {
            return run_workspace_contained(payload, &root, authority, receipt, signals);
        }
        if let Some(route) = readonly::readonly_route(receipt) {
            if route.1 == readonly::NODE_TOOL_PROFILE
                && root == workspace
                && readonly::nested::eligible(&peeled.core, &root, &peeled.directory)
            {
                let asked = with_core(payload, &peeled.core, &path_text(&peeled.directory)?);
                let nested = readonly::nested::Nested {
                    original: payload,
                    directory: &peeled.directory,
                };
                return bounded(peeled.output.as_ref(), signals, || {
                    readonly::run(Some(nested), &asked, &root, authority, route, signals)
                });
            }
        }
        return Err(Failure::unauthorized_at("cd_receipt_mismatch"));
    }
    let asked = with_core(payload, &peeled.core, &path_text(&peeled.directory)?);
    bounded(peeled.output.as_ref(), signals, || {
        let receipt = authority
            .authorize(&asked)
            .ok_or_else(|| Failure::unauthorized_at("cd_authorize"))?;
        contained(&asked, &root, authority, &receipt, signals)
    })
}

pub(super) use guard_command::contained_expectation::contained_receipt;

/// Whether a core with no root runs whole from the workspace: only on a
/// workspace receipt, and only with contained entry on for the harness, so a
/// call keeps failing where it did before entry.
fn unrooted_runs_whole(receipt: &Map<String, Value>, guard_home: &Path, harness: &str) -> bool {
    receipt_matches(receipt) && guard_command::contained_entry::enabled(Some(guard_home), harness)
}

/// The root a peeled `directory` runs from, and whether it is that root as
/// spelled: the project `nested` in the workspace, the workspace when the
/// directory lies in it, else the root of the sibling repository holding it.
/// `None` when it is in neither.
fn rooted(
    directory: &Path,
    workspace: &Path,
    home: &str,
    nested: Option<&Path>,
) -> Option<(PathBuf, bool)> {
    let inside = std::fs::canonicalize(workspace).ok()?;
    let resolved = std::fs::canonicalize(directory).ok()?;
    let root = if let Some(nested) = nested {
        nested.to_path_buf()
    } else if resolved.starts_with(&inside) {
        inside
    } else {
        let query = directory.to_str()?;
        let plan = contained_wrapper_plan("", workspace.to_str()?, None, Some(home), Some(query));
        std::fs::canonicalize(plan.project_root?).ok()?
    };
    let at_root = directory == root;
    Some((root, at_root))
}

/// `payload` for `core`, asked from `directory`.
fn with_core(payload: &Map<String, Value>, core: &str, directory: &str) -> Map<String, Value> {
    let mut asked = payload.clone();
    let mut tool_input = payload
        .get("tool_input")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    tool_input.insert("command".to_owned(), Value::String(core.to_owned()));
    asked.insert("tool_input".to_owned(), Value::Object(tool_input));
    asked.insert("cwd".to_owned(), Value::String(directory.to_owned()));
    asked
}

/// Run the core with its output redirected and filtered as `output` says,
/// then print the status echo's line. A filter that fails replaces the
/// core's own failure, as it does in Guard's own sink.
fn bounded(
    output: Option<&ContainedOutput>,
    signals: &process::Signals,
    run: impl FnOnce() -> Outcome<i32>,
) -> Outcome<i32> {
    // A scratch log is opened first, as the shell opens it, and takes the
    // output the core prints in place of the terminal.
    let log = match output.and_then(|output| output.file.as_deref()) {
        Some(path) => Some(
            output::open_log(path).ok_or_else(|| Failure::unauthorized_at("output_log_open"))?,
        ),
        None => None,
    };
    let capture = output.is_some_and(|output| output.kind != "all") || log.is_some();
    let merge = output.is_some_and(|output| output.merge_stderr);
    // A core wrapped again is peeled only by Guard's own sink.
    if !signals.output.enter(merge, capture) {
        return Err(Failure::unauthorized_at("output_nested"));
    }
    let result = run();
    let (captured, cut) = signals.output.leave();
    let result = deadline_reported(result, output, signals);
    let mut saved = true;
    let chain = match (output, log) {
        (_, Some(file)) => {
            if let Err(error) = output::write_log(file, &captured, cut) {
                // The log holds only part of the output, so the output goes to
                // the terminal instead, and the run counts as failed, as a
                // program that cannot write its output fails under the shell.
                // The finished core is never run again.
                saved = false;
                signals.output.err(
                    format!("hol-guard: the output could not be saved to the log: {error}\n")
                        .as_bytes(),
                );
                signals.output.show_err(&captured, cut);
            }
            None
        }
        (Some(output), None) if capture => {
            filters::emit(output, (&captured, cut), &signals.output)?
        }
        _ => None,
    };
    let exit_code = match result? {
        0 if !saved => 1,
        code => code,
    };
    let Some(output) = output else {
        return Ok(exit_code);
    };
    let ended = status(output.kind, exit_code, chain);
    if let Some(label) = output.status_label.as_ref() {
        // `${PIPESTATUS[0]}` asks for the first stage of the pipeline, which
        // is the core, rather than for the status the filters behind it left.
        let ended = if output.status_from_core {
            exit_code
        } else {
            ended
        };
        signals.output.out(format!("{label}{ended}\n").as_bytes());
        // The shell's status is the echo's own.
        return Ok(0);
    }
    // A report with arms prints the one the shell would have reached, and the
    // status is that echo's.
    let arm = if ended == 0 {
        output.success_label.as_ref()
    } else {
        output.failure_label.as_ref()
    };
    let Some(label) = arm else {
        // The shell reached no echo, so the status is the one the run itself
        // ended on: after a bounded filter the filter's, after a chain its
        // last stage's, and otherwise the core's.
        return Ok(ended);
    };
    signals.output.out(format!("{label}\n").as_bytes());
    Ok(0)
}

/// A run stopped at its deadline ends as `timeout` ends it under the shell:
/// with status 124, after which the report the agent wrote still runs, so a
/// `|| echo <label>` fallback prints and the call succeeds. The deadline is
/// the one the agent asked for or Guard's cap below it; nothing else the
/// sink refuses ends this way.
fn deadline_reported(
    result: Outcome<i32>,
    output: Option<&ContainedOutput>,
    signals: &process::Signals,
) -> Outcome<i32> {
    let reported = output
        .is_some_and(|output| output.status_label.is_some() || output.failure_label.is_some());
    match result {
        Err(failure) if reported && failure.reason == DEADLINE_REASON => {
            signals
                .output
                .err(format!("{}: {}\n", failure.reason, failure.message).as_bytes());
            Ok(failure.exit_code)
        }
        other => other,
    }
}

/// The reason a run stopped at its deadline gives.
const DEADLINE_REASON: &str = "pytest_restricted_timeout";

/// What the echo's `$?` reads: after a chain, its last stage's status; after
/// `head` or `tail`, theirs; otherwise the core's.
fn status(kind: &str, exit_code: i32, chain: Option<i32>) -> i32 {
    match kind {
        "pipe" => chain.unwrap_or(0),
        "head" | "tail" => 0,
        _ => exit_code,
    }
}

/// A nested read-only tool must pass the same directory check at launch.
pub(super) fn route_core(
    command: &str,
    workspace: &str,
    home: &str,
    nested_tool: bool,
) -> Option<String> {
    let workspace = std::fs::canonicalize(workspace).unwrap_or_else(|_| PathBuf::from(workspace));
    let plan = contained_wrapper_plan(command, workspace.to_str()?, None, Some(home), None);
    if plan.refusal.is_some() || plan.worktree_add.is_some() {
        return None;
    }
    let Some(peeled) = plan.plan else {
        return Some(command.to_owned());
    };
    let (root, at_root) = rooted(
        &peeled.directory,
        &workspace,
        home,
        plan.nested_project.as_deref(),
    )?;
    let nested = nested_tool
        && root == workspace
        && readonly::nested::eligible(&peeled.core, &root, &peeled.directory);
    let root = if nested {
        peeled.directory.to_str()?
    } else {
        root.to_str()?
    };
    let inner = contained_wrapper_plan(&peeled.core, root, None, Some(home), None);
    let context = guard_command::pretool::PathContext {
        home_dir: Some(home),
        cwd: Some(root),
        ..Default::default()
    };
    let projected = guard_command::pretool::generic::contained_target(&peeled.core, context);
    ((at_root || nested) && inner.refusal.is_none() && inner.plan.is_none() && projected.is_none())
        .then_some(peeled.core)
}

#[cfg(all(test, unix))]
#[path = "contained_workspace_sink_entry_run_tests.rs"]
mod entry_run_tests;

#[cfg(test)]
#[path = "contained_workspace_sink_wrapper_tests.rs"]
mod tests;
