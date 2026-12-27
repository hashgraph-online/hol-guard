//! The text a contained call is routed and decided as, and the directories
//! a leading `cd` may name for the native sink.

use serde_json::{Map, Value};

/// The call the denial was answered for, when a trailing group or a
/// virtualenv activation moved it. `source .venv/bin/activate && pytest -q`
/// exports settings and runs nothing else, so the pre-tool pass hands the
/// verdict to `pytest` and answers for `.venv/bin/pytest -q`; and
/// `(.venv/bin/pytest -q)` runs exactly the list inside its parentheses, so
/// the pass answers for that list. The sink plans the command it is given,
/// and it models neither a shell builtin nor a group, so handing it the
/// unprojected text leaves it unable to build a plan for a call Guard already
/// judged. This cannot widen authority: the sink reruns native authority on
/// the snapshot and needs a matching denial of its own, and the projected
/// text is the user's own command with the wrapping it already resolved
/// removed. Any other command has no projection and keeps its own bytes,
/// as does a call with its own `cwd` argument: the pass reads that call
/// from the directory the argument names, and the sink settles the
/// directory before it projects the text.
pub(super) fn projected_input(
    original: &Map<String, Value>,
    workspace: &str,
    home_dir: &str,
) -> Option<Map<String, Value>> {
    if original.contains_key("cwd") {
        return None;
    }
    let command = original.get("command")?.as_str()?;
    // The pre-tool pass answered with the settled workspace, not the spelling
    // the harness sent. Reading the payload's own `cwd` here would resolve the
    // activation script against `~/project` or a symlinked path the verdict
    // never used, and the route would carry text Guard did not answer for.
    let projected = guard_command::pretool::generic::contained_target(
        command,
        guard_command::pretool::PathContext {
            home_dir: Some(home_dir),
            cwd: Some(workspace),
            ..Default::default()
        },
    )?;
    let mut input = original.clone();
    input.insert("command".to_owned(), Value::String(projected));
    Some(input)
}

/// The call the runtime's own sink is asked about for a call with its own
/// `cwd` argument: the argument written as a leading `cd` into that
/// directory, as the sink settles it, then projected. `None` for any other
/// call, and for an argument the sink refuses, which keeps Guard's own sink.
#[cfg(unix)]
pub(super) fn directory_input(
    original: &Map<String, Value>,
    workspace: &str,
    home_dir: &str,
) -> Option<Map<String, Value>> {
    if !original.contains_key("cwd") {
        return None;
    }
    let changed = crate::contained_workspace_sink::directory_change(
        original,
        std::path::Path::new(workspace),
        std::path::Path::new(home_dir),
    )?;
    Some(projected_input(&changed, workspace, home_dir).unwrap_or(changed))
}

/// What the box of this session's call sees, open while a route asks whether
/// the runtime's sink launches the call. The sink opens the same view before
/// it plans, so a folder the session was granted is followed in both.
pub(crate) fn session_view(
    guard_home: &str,
    harness: &str,
    session: Option<&str>,
    workspace: &str,
    home: &str,
) -> guard_command::contained_box_view::Scope {
    use std::path::Path;
    guard_command::contained_box_view::open(
        Some(Path::new(guard_home)),
        harness,
        session.filter(|session| !session.is_empty()),
        Path::new(workspace),
        Some(Path::new(home)),
    )
}

/// [`session_view`] for the session `payload` names.
pub(super) fn payload_view(
    target: &super::SinkTarget<'_>,
    payload: &Map<String, Value>,
) -> guard_command::contained_box_view::Scope {
    let session = guard_command::contained_box_view::session_identity_keys(target.harness)
        .iter()
        .find_map(|key| payload.get(*key).and_then(Value::as_str));
    session_view(
        target.guard_home,
        target.harness,
        session,
        target.workspace,
        target.home_dir,
    )
}

/// Whether a leading `cd` to `target` starts where both sinks start it, and
/// the sink can place every later folder change of `command` too.
#[cfg(any(target_os = "macos", target_os = "linux", all(unix, test)))]
pub(super) fn followed_from(command: &str, workspace: &str, home: &str, target: &str) -> bool {
    (super::strictly_inside(workspace, target) || project_root(workspace, home, target))
        && guard_command::pretool::sink_follows_folder_changes(
            command,
            &std::fs::canonicalize(workspace).unwrap_or_else(|_| workspace.into()),
            home,
        )
}

/// Whether `target`, from the workspace, names the workspace root or a
/// sibling repository's root: where Guard's own sink peels a leading `cd`
/// and asks about the rest again, as the native sink's wrapper peel does.
#[cfg(any(target_os = "macos", target_os = "linux", all(unix, test)))]
pub(super) fn project_root(workspace: &str, home: &str, target: &str) -> bool {
    let (Ok(root), Ok(directory)) = (
        std::fs::canonicalize(workspace),
        std::fs::canonicalize(std::path::Path::new(workspace).join(target)),
    ) else {
        return false;
    };
    if !directory.is_dir() {
        return false;
    }
    let Some(query) = directory.to_str() else {
        return false;
    };
    directory == root
        || guard_command::pretool::contained_wrapper_plan(
            "",
            workspace,
            None,
            Some(home),
            Some(query),
        )
        .project_root
        .and_then(|sibling| std::fs::canonicalize(sibling).ok())
            == Some(directory)
}

#[cfg(not(unix))]
pub(super) fn directory_input(
    _original: &Map<String, Value>,
    _workspace: &str,
    _home_dir: &str,
) -> Option<Map<String, Value>> {
    None
}

/// Programs whose `-C` is context lines, copy detection or output format, and
/// whose flags never move the working directory.
#[cfg(any(target_os = "macos", target_os = "linux", all(unix, test)))]
const READERS: [&str; 10] = [
    "ack",
    "ag",
    "colordiff",
    "diff",
    "egrep",
    "fgrep",
    "grep",
    "ls",
    "rg",
    "zgrep",
];
/// The Git subcommands that take `-C` themselves. Git's own directory flag
/// comes before the subcommand.
#[cfg(any(target_os = "macos", target_os = "linux", all(unix, test)))]
const GIT_READERS: [&str; 5] = ["blame", "diff", "grep", "log", "show"];

/// `command` without the simple commands that only read, so their flags are
/// not taken for directory flags. Text the model does not read exactly, a
/// substitution, and a wrapped reader (`env -C dir grep`) are all left in.
#[cfg(any(target_os = "macos", target_os = "linux", all(unix, test)))]
pub(super) fn without_readers(command: &str) -> std::borrow::Cow<'_, str> {
    let whole = std::borrow::Cow::Borrowed(command);
    if command.contains("$(") || command.contains("<(") || command.contains('`') {
        return whole;
    }
    let Ok(model) = guard_command::parse_command(&guard_command::CommandModelRequestV1 {
        command: command.to_owned(),
        dialect: "posix".into(),
        transport: "shell_string".into(),
        extraction_provenance: "pre-tool-generic".into(),
    }) else {
        return whole;
    };
    let reads = |segment: &guard_command::CommandSegmentV1| {
        let Some(program) = segment.executable.as_deref() else {
            return false;
        };
        let program = program.rsplit('/').next().unwrap_or(program);
        segment.wrapper_chain.is_empty()
            && (READERS.contains(&program)
                || program == "git"
                    && segment
                        .arguments
                        .first()
                        .is_some_and(|word| GIT_READERS.contains(&word.as_str())))
    };
    if model.confidence != "exact" || !model.segments.iter().any(reads) {
        return whole;
    }
    let movers: Vec<&str> = model
        .segments
        .iter()
        .filter(|segment| !reads(segment))
        .flat_map(|segment| segment.executable.iter().chain(&segment.arguments))
        .map(String::as_str)
        .collect();
    std::borrow::Cow::Owned(movers.join(" "))
}

/// Whether only the runtime's sink can launch this workspace sandbox call,
/// so Guard's own sink would end it instead of running it: contained entry
/// admitted its whole text, which that sink prepares without; it moves into a
/// temporary folder the box reads; or it reads a script or data file outside
/// the workspace, of which that sink takes one Python or JavaScript file.
#[cfg(unix)]
pub(crate) fn only_the_runtime_sink_launches(
    response: &Value,
    original: &Map<String, Value>,
    workspace: &str,
    home: &str,
) -> bool {
    use crate::contained_workspace_sink::{WORKSPACE_PROFILE, WORKSPACE_REASON};
    let text = |name: &str| response.get(name).and_then(Value::as_str);
    if text("reason_code") != Some(WORKSPACE_REASON)
        || text("required_execution_profile") != Some(WORKSPACE_PROFILE)
        || original.contains_key("cwd")
    {
        return false;
    }
    let workspace = std::fs::canonicalize(workspace).unwrap_or_else(|_| workspace.into());
    original
        .get("command")
        .and_then(Value::as_str)
        .is_some_and(|command| {
            guard_command::pretool::runs_only_with_contained_entry(command, &workspace, home)
                || guard_command::restricted_pytest::workspace_script_reads(
                    command,
                    &workspace,
                    Some(std::path::Path::new(home)),
                )
                .is_some_and(|reads| !reads.is_empty())
                || guard_command::restricted_pytest::workspace_scratch_root(
                    command,
                    &workspace,
                    Some(std::path::Path::new(home)),
                )
                .is_some()
        })
}
