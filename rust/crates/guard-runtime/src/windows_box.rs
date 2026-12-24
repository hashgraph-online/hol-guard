//! The Windows workspace-write box (ADR 0031).
//!
//! The box starts no shell. The planner has read a command into steps
//! (`windows_workspace`), and `contained-box-windows` runs the whole list
//! against one private copy of the workspace: every step sees what the steps
//! before it changed, and the difference is copied back once, after the last
//! process has ended and only when the list was run to its end. What the live
//! files held is kept in the undo journal first.
//!
//! A list enters only when the harness's sandbox switch is on ([`mark`]).
//! Once it has entered it never falls back to the live tree: a copy that
//! cannot be made, a budget that runs out or a change to a withheld name ends
//! the command with an error and leaves the live files as they were.
use crate::windows_readonly::box_run::{self, Withholding};
use crate::windows_readonly::canonical;
use guard_command::contained_entry;
use guard_command::restricted_command::RestrictedPytestError;
use guard_contained_process::box_layer::{Hold, Layer};
use guard_undo_journal::Budget;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

#[path = "windows_box_output.rs"]
mod output;
#[path = "windows_box_steps.rs"]
mod steps;
#[cfg(test)]
#[path = "windows_box_tests.rs"]
mod tests;

pub(crate) const COMMAND: &str = "contained-box-windows";
/// Under the Guard home, beside the Unix journal's own folder.
pub(crate) const JOURNAL: &str = "box-journal";
const UNAVAILABLE: &str = "workspace_box_unavailable";
const NOT_APPLIED: &str = "workspace_box_not_applied";
const REFUSED: i32 = 126;
/// A process's command line holds 32,767 units; the rest is for the options.
const MAX_TEXT_UNITS: usize = 24_000;
/// What the copies around each run may take beside the run's own deadline.
const COPY_SECONDS: u64 = 120;
const MAX_SECONDS: u64 = 86_400;
const OPTIONS: [&str; 6] = [
    "--workspace",
    "--home",
    "--guard-home",
    "--harness",
    "--digest",
    "--timeout-seconds",
];

/// Why a boxed list ended without its changes, as it is printed.
#[derive(Debug)]
pub(crate) struct Refusal {
    reason: String,
    message: String,
}

impl From<RestrictedPytestError> for Refusal {
    fn from(error: RestrictedPytestError) -> Self {
        let withheld = error
            .message
            .ends_with(guard_contained_process::WITHHELD_LEFT);
        let message = if withheld {
            guard_contained_process::WITHHELD_LEFT.to_owned()
        } else {
            error.message
        };
        failed(&message)
    }
}

/// A list that stopped before its changes were copied back.
fn failed(message: &str) -> Refusal {
    let message = message.trim_end_matches('.');
    Refusal {
        reason: NOT_APPLIED.to_owned(),
        message: format!("{message}. None of its changes were applied to the workspace."),
    }
}

/// A list that was not started.
fn unavailable(message: &str) -> Refusal {
    Refusal {
        reason: UNAVAILABLE.to_owned(),
        message: format!("{message} The command did not run."),
    }
}

fn invalid() -> Refusal {
    failed("Invalid workspace sandbox plan")
}

fn runs(steps: &[Value]) -> impl Iterator<Item = &Value> {
    steps
        .iter()
        .filter(|step| step["kind"] == "run")
        .map(|step| &step["plan"])
}

/// Hands `plan` to the box when the harness's switch is on and the box can
/// run all of it. The sink then starts `box.argv` instead of the steps. With
/// the switch off the plan is left exactly as it was.
pub(crate) fn mark(input: &Value, plan: &mut Value) {
    if let Some(boxed) = entry(input, plan) {
        plan["box"] = boxed;
    }
}

fn entry(input: &Value, plan: &Value) -> Option<Value> {
    let field = |name: &str| input[name].as_str();
    let (text, harness) = (field("text")?, field("harness")?);
    let (workspace, home, guard_home) = (field("workspace")?, field("home")?, field("guard_home")?);
    let timeout = input["timeout_seconds"].as_u64()?;
    if !contained_entry::enabled(Some(Path::new(guard_home)), harness) {
        return None;
    }
    let units = text.encode_utf16().count() + text.matches(['"', '\\']).count();
    if units > MAX_TEXT_UNITS || !eligible(plan, Path::new(guard_home)) {
        return None;
    }
    let count = runs(plan["steps"].as_array()?).count() as u64;
    let bound = timeout
        .checked_mul(count.max(1))?
        .checked_add(COPY_SECONDS * (count + 2))?
        .min(MAX_SECONDS);
    let backend = canonical(&std::env::current_exe().ok()?)?;
    Some(json!({
        "argv": [
            backend, COMMAND,
            "--workspace", workspace,
            "--home", home,
            "--guard-home", guard_home,
            "--harness", harness,
            "--digest", digest(plan),
            "--timeout-seconds", timeout.to_string(),
            "--", text,
        ],
        "timeout_seconds": bound,
    }))
}

/// The plan the switch was asked about. The runtime's own place is left out:
/// it is the program that is running.
fn digest(plan: &Value) -> String {
    let mut steps = plan["steps"].clone();
    for step in steps.as_array_mut().into_iter().flatten() {
        if let Some(run) = step["plan"].as_object_mut() {
            run.remove("backend_executable");
        }
    }
    let bound = json!({ "root": plan["root"], "steps": steps }).to_string();
    hex::encode(Sha256::digest(bound))
}

/// Whether the box can run every step. One it cannot keeps the whole list on
/// the route it has today, which is decided here and never after the start.
fn eligible(plan: &Value, guard_home: &Path) -> bool {
    let (Some(root), Some(steps)) = (plan["root"].as_str(), plan["steps"].as_array()) else {
        return false;
    };
    let root = Path::new(root);
    let Ok(withholding) = Withholding::new(root, runs(steps).any(cargo)) else {
        return false;
    };
    // The copy would hold Guard's own files, and a run could change them.
    if contained_entry::guard_home_within(root, guard_home).is_some() {
        return false;
    }
    let mut changed = false;
    for step in steps {
        match step["kind"].as_str() {
            Some("enter" | "print" | "fail" | "save" | "exit" | "list") => {}
            Some("run") => {
                changed = true;
                if copies_environment(&step["plan"]) {
                    return false;
                }
            }
            // The copy does not hold these, so there is nothing to remove.
            Some("remove") => {
                changed = true;
                let named = step["paths"].as_array().is_some_and(|paths| {
                    paths.iter().all(|path| {
                        path.as_str()
                            .and_then(|path| Path::new(path).strip_prefix(root).ok())
                            .is_some_and(|path| !withholding.names(path))
                    })
                });
                if !named {
                    return false;
                }
            }
            // A read after a change reads the copy, which has neither the
            // live path nor the withheld folders the words name.
            Some("read") if changed && reaches_outside(&step["stages"]) => return false,
            Some("read") => {}
            // A program that runs outside the sandbox sees the live tree.
            _ => return false,
        }
    }
    changed
}

fn cargo(run: &Value) -> bool {
    run["executable"]
        .as_str()
        .and_then(|program| Path::new(program).file_stem())
        .is_some_and(|name| name.eq_ignore_ascii_case("cargo"))
}

/// Whether the interpreter is one the workspace itself holds.
fn copies_environment(run: &Value) -> bool {
    match (run["executable"].as_str(), run["workspace"].as_str()) {
        (Some(program), Some(workspace)) => Path::new(program).starts_with(workspace),
        _ => true,
    }
}

fn reaches_outside(stages: &Value) -> bool {
    let words = stages.as_array().into_iter().flatten();
    words
        .flat_map(|stage| stage.as_array().into_iter().flatten())
        .filter_map(Value::as_str)
        .any(|word| {
            let word = word.to_ascii_lowercase();
            word.starts_with(['/', '\\'])
                || word.contains(":/")
                || word.contains(":\\")
                || ["node_modules", "__pycache__", "target", ".venv"]
                    .iter()
                    .any(|name| word.contains(name))
        })
}

/// The launch options of one run step, as the snapshot runner reads them.
fn launch(run: &Value, timeout: u64) -> Option<Vec<String>> {
    let field = |name: &str| run[name].as_str().map(str::to_owned);
    let timeout = match &run["timeout_seconds"] {
        Value::Null => timeout,
        bound => timeout.min(bound.as_u64().filter(|bound| *bound > 0)?),
    };
    let mut arguments = vec![
        "contained-readonly-windows".to_owned(),
        "--profile".to_owned(),
        field("profile_version")?,
        "--workspace".to_owned(),
        field("workspace")?,
        "--cwd".to_owned(),
        field("cwd")?,
        "--timeout-seconds".to_owned(),
        timeout.to_string(),
    ];
    if let Some(path) = field("python_path") {
        arguments.extend(["--python-path".to_owned(), path]);
    }
    arguments.push("--".to_owned());
    for word in run["command"].as_array()? {
        arguments.push(word.as_str()?.to_owned());
    }
    Some(arguments)
}

/// The folder the undo records are kept in, made for this user alone. One
/// that others could have changed is not used.
pub(crate) fn journal(guard_home: &Path, create: bool) -> Option<PathBuf> {
    use guard_runtime_windows_process as process;
    let folder = std::fs::canonicalize(guard_home).ok()?.join(JOURNAL);
    if create && !folder.exists() {
        process::create_owner_only_directory(&folder).ok()?;
    }
    let found = std::fs::symlink_metadata(&folder).ok()?;
    (found.is_dir()
        && !found.is_symlink()
        && process::owned_by_current_user(&folder)
        && process::writable_only_by_trusted(&folder)
        && process::closed_to_replacement(&folder))
    .then_some(folder)
}

/// The `PATH` the sink planned with: it makes every entry absolute.
fn search_path() -> String {
    let path = std::env::var("PATH").unwrap_or_default();
    let entries = std::env::split_paths(&path).filter_map(|entry| std::path::absolute(entry).ok());
    std::env::join_paths(entries)
        .ok()
        .and_then(|path| path.into_string().ok())
        .unwrap_or_default()
}

struct Request {
    input: Value,
    digest: String,
    timeout: u64,
}

fn request(arguments: &[String]) -> Option<Request> {
    let (options, text) = arguments.split_at_checked(OPTIONS.len() * 2)?;
    let [separator, text] = text else {
        return None;
    };
    let named = options
        .chunks(2)
        .zip(OPTIONS)
        .all(|(pair, name)| pair[0] == name && !pair[1].is_empty());
    if !named || separator != "--" {
        return None;
    }
    let value = |index: usize| options[index * 2 + 1].clone();
    let timeout: u64 = value(5).parse().ok()?;
    Some(Request {
        input: json!({
            "text": text,
            "workspace": value(0),
            "home": value(1),
            "guard_home": value(2),
            "harness": value(3),
            "timeout_seconds": timeout,
            "search_path": search_path(),
        }),
        digest: value(4),
        timeout: (1..=MAX_SECONDS).contains(&timeout).then_some(timeout)?,
    })
}

pub(crate) fn is_command(arguments: &[String]) -> bool {
    arguments.first().is_some_and(|name| name == COMMAND)
}

/// Entry point for `hol-guard-runtime contained-box-windows`.
pub(crate) fn main(arguments: &[String]) -> i32 {
    let (mut stdout, mut stderr) = (std::io::stdout(), std::io::stderr());
    let mut sinks = output::Sinks {
        stdout: &mut stdout,
        stderr: &mut stderr,
    };
    let result = request(&arguments[1..])
        .ok_or_else(|| unavailable("The sandbox request could not be read."))
        .and_then(|request| run(&request, &mut sinks));
    match result {
        Ok(status) => status,
        Err(refusal) => {
            let Refusal { reason, message } = refusal;
            sinks.err(format!("{reason}: {message}\n").as_bytes());
            REFUSED
        }
    }
}

/// Plans the text again and runs it only when the switch is still on and the
/// plan is the one the sink was given.
fn run(request: &Request, sinks: &mut output::Sinks<'_>) -> Result<i32, Refusal> {
    let changed = || unavailable("The command evidence changed before launch.");
    let mut plan = crate::windows_workspace::plan(&request.input).map_err(|_| changed())?;
    mark(&request.input, &mut plan);
    if plan["box"].is_null() || digest(&plan) != request.digest {
        return Err(changed());
    }
    let guard_home = Path::new(request.input["guard_home"].as_str().unwrap_or_default());
    execute(&plan, guard_home, request.timeout, sinks)
}

fn execute(
    plan: &Value,
    guard_home: &Path,
    timeout: u64,
    sinks: &mut output::Sinks<'_>,
) -> Result<i32, Refusal> {
    let root = PathBuf::from(plan["root"].as_str().ok_or_else(invalid)?);
    let list = plan["steps"].as_array().ok_or_else(invalid)?;
    let journal = journal(guard_home, true).ok_or_else(|| {
        unavailable("Guard could not keep an undo copy of what this command would change.")
    })?;
    // Every run is read against the live workspace before anything starts.
    let prepared = runs(list)
        .map(|run| {
            let arguments = launch(run, timeout).ok_or_else(invalid)?;
            box_run::prepare(&arguments).map_err(|error| unavailable(&error.message))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let cargo = prepared.iter().any(box_run::Prepared::cargo);
    let withholding =
        Withholding::new(&root, cargo).map_err(|error| unavailable(&error.message))?;
    let withhold = |path: &Path| withholding.names(path);
    let budget = Budget::default();
    let layer = Layer::stage(
        &std::env::temp_dir(),
        std::slice::from_ref(&root),
        &withhold,
        budget,
    )
    .map_err(|hold| {
        unavailable(&format!(
            "Guard could not make a private copy of the workspace ({hold})."
        ))
    })?;
    let mut steps = steps::Steps {
        root: &root,
        layer: &layer,
        withholding: &withholding,
        runs: prepared.into_iter(),
        changed: false,
    };
    let status = steps.run(list, sinks)?;
    let copied = layer.copy_back(&journal, &withhold).map_err(|stopped| {
        match (&stopped.call, &stopped.hold) {
            (None, Hold::Journal(_)) => {
                failed("Guard could not keep an undo copy of what this command changed")
            }
            (None, hold) => failed(&format!("Guard did not copy the changes back ({hold})")),
            (Some(call), hold) => Refusal {
                reason: NOT_APPLIED.to_owned(),
                message: format!(
                    "Guard stopped while copying the changes back ({hold}). {} of them were \
                     applied. To take them back, run this in the workspace folder: \
                     hol-guard undo restore --call {call}",
                    stopped.applied
                ),
            },
        }
    })?;
    if !copied.kept_directories.is_empty() {
        sinks.err(
            format!(
                "hol-guard: {} folders the command removed were kept, because they hold \
                 names the sandbox withholds\n",
                copied.kept_directories.len()
            )
            .as_bytes(),
        );
    }
    Ok(status)
}
