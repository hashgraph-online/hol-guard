//! A fed Python program after a `cd` into a folder of the workspace.
//!
//! Agents that work on one part of a checkout enter it first: `cd
//! packages/api && python3 - <<'EOF'`. The same program runs in the workspace
//! sandbox from the folder the hook reports, but after a `cd` anywhere else
//! the checks on the modules it imports and the paths it opens would have
//! read the wrong folder, so the command kept its review.
//!
//! Here the text after the `cd` is judged from the folder the `cd` enters, as
//! if the hook had reported that folder, and has to earn the sandbox by
//! itself. The whole command has to earn it from the workspace root as well,
//! where the sandbox runs it, so entering a folder never admits what either
//! reading would hold. The two readings also have to agree on the modules the
//! program imports: one the root has and the folder lacks comes from somewhere
//! neither reading looked. One `cd` is read, joined with `&&`: after a `;` the
//! program would also run where a failed `cd` left the shell.
//!
//! An import is not the only way to run a file of the folder. What a program
//! loads through `runpy` or a source loader, hands to a test runner or starts
//! as another process is text neither reading opened, so a program that names
//! one of those keeps its review after a `cd`. So does one that holds `exec`
//! or its like under another name, where no check sees the call.

use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::time::Instant;

use guard_contracts::{GuardExecutionEnvironmentV1, PreToolResultV1};
use regex::Regex;
use serde_json::Value;

use super::super::command_rewrite::payload_with_command;
use super::super::evaluate_envelope;
use super::{cd, readers};
use crate::native_command_controls::CompiledNativeCommandControls;
use crate::pretool::script_content::fed;
use crate::pretool::{workspace_contained, PathContext};

/// What runs a file no import names: a source loader, a test runner, a
/// profiler or debugger given code to run, or another process.
static RUNS_AN_UNREAD_FILE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"\b(?:runpy|imp|pkgutil|zipimport|run_path|run_module|\w*Loader|load_module",
        r"|exec_module|load_source|source_to_code|spec_from_file_location",
        r"|spec_from_loader|__loader__|__spec__|runsource|runcode|importfile",
        r"|InteractiveConsole|InteractiveInterpreter",
        r"|\w*subprocess\w*|multiprocessing|pty|\w*[Pp]open\w*)\b",
        r"|\b(?:system|startfile|\w*spawn\w*|exec(?:l|le|lp|lpe|v|ve|vp|vpe|file))\s*\(",
        // The same function under another name (`run = os.system`).
        r"|\.\s*(?:system|startfile|\w*spawn\w*|exec(?:l|le|lp|lpe|v|ve|vp|vpe|file))\b",
        r"|\b(?:pytest|unittest|timeit|doctest|pydoc|pdb|cProfile)\s*\.\s*\w+\s*\(",
        r"|\bfrom\s+(?:pytest|timeit|doctest|pydoc|pdb|cProfile)\s+import\b",
        r"|\bfrom\s+unittest\s+import\b.*\bmain\b",
    ))
    .unwrap()
});

/// The same functions reached without calling them by name, where no check
/// sees the call: `run = exec`, `getattr(os, "system")`, a lookup in a
/// module's `__dict__`. Also what runs code out of a data, path or settings
/// file, or loads a compiled library.
static RUNS_CODE_UNDER_ANOTHER_NAME: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        // `exec` or `eval` as a value: assigned, passed on, listed, returned.
        r"(?:[=(,\[{:\\]|\b(?:return|yield|else|or|and|in|lambda))\s*(?:exec|eval)[ \t]*",
        r"(?:[,)\]};:.#\\\r\n]|$|(?:if|for|or|and|else|as|is|in)\b)",
        r"|\b(?:exec|eval)\s*\.\s*__call__|\b(?:__builtins__|builtins)\b",
        r"|\b(?:system|startfile|\w*spawn\w*|exec\w+)\s+as\b",
        r"|\b(?:getattr|attrgetter|methodcaller)\s*\([^)]*",
        r#"['"](?:exec\w*|eval|system|startfile|\w*spawn\w*)['"]"#,
        r"|(?:\b__dict__|\b(?:vars|globals|locals)\s*\([^)]*\))",
        r"\s*(?:\[|\.\s*(?:get|items|values)\b)",
        r"|\b(?:shelve|marshal|dill|cloudpickle|joblib|Unpickler|ctypes)\b",
        r"|\bpickle\s*\.\s*load\b|\bpickle\s*\.\s*loads\s*\([^\n]*\b(?:open|read\w*)\b",
        r"|\b(?:addsitedir|addpackage|execsitecustomize|fileConfig|run_setup)\b",
        r"|\b(?:profile|bdb|trace)\s*\.\s*(?:run\w*|Trace|Bdb|Profile)\s*\(",
    ))
    .unwrap()
});

/// The workspace sandbox verdict for `command`, from the folder the hook
/// reports ([`super::contained_here`]) or from the one its `cd` enters.
#[allow(clippy::too_many_arguments)]
pub(in crate::pretool) fn contained(
    harness: &str,
    event: &str,
    payload: &Value,
    command: &str,
    controls: Option<&CompiledNativeCommandControls>,
    deadline: Option<Instant>,
    context: PathContext<'_>,
    execution_environment: Option<&GuardExecutionEnvironmentV1>,
) -> Option<PreToolResultV1> {
    let here = super::contained_here(
        harness,
        event,
        payload,
        command,
        controls,
        deadline,
        context,
        execution_environment,
    );
    // Windows spells one folder in more ways than the comparisons below read,
    // so a `cd` there keeps its review.
    if here.is_some()
        || cfg!(windows)
        || !workspace_contained::host_eligible(harness, event, payload)
    {
        return here;
    }
    let root = workspace_contained::sandbox_directory(context)?;
    let (projected, _, _, after_lead) = super::project_scan(command, Some(&root))?;
    if !after_lead || !program_after_cd(&projected, &root) {
        return None;
    }
    let (word, program) = cd::split_cd(command)?;
    let folder = folder_below(word, &root)?;
    let launch = cd::split_cd(&projected)?.1;
    if cd::verified_target(&projected, context)? != folder
        || fed::imports_only_from(program, launch, &root, &folder)
        || RUNS_AN_UNREAD_FILE.is_match(program)
        || RUNS_CODE_UNDER_ANOTHER_NAME.is_match(program)
    {
        return None;
    }
    let evaluate = |payload: &Value, controls, context, redirects| {
        evaluate_envelope(
            harness,
            event,
            payload,
            controls,
            deadline,
            context,
            execution_environment,
            redirects,
        )
    };
    let sandboxed = |result: &PreToolResultV1| {
        result.reason_code == workspace_contained::REASON
            && result.minimum_action == "sandbox-required"
            && !result.action.sensitive_target
    };
    let inside = PathContext {
        cwd: Some(folder.to_str()?),
        ..context
    };
    let program_payload = payload_with_command(payload, command, program);
    if !sandboxed(&evaluate(&program_payload, controls, inside, true)) {
        return None;
    }
    // A protected word in the program's text is settled by a walk of the
    // folder it was judged from. The sandbox leaves the whole workspace
    // readable, so the walk has to cover that.
    let raw = evaluate(&program_payload, None, inside, false);
    if raw.action.sensitive_target
        && !workspace_contained::sensitive::reviewed_read(
            &raw,
            program,
            inside,
            &program_payload,
            &root,
        )
    {
        return None;
    }
    let projected_payload = payload_with_command(payload, command, &projected);
    let whole = evaluate(&projected_payload, controls, context, false);
    super::contained_shape(command, &projected, &root)?;
    sandboxed(&whole).then_some(whole)
}

/// Whether `projected` is one `cd <word> && ` before Python fed on standard
/// input, alone or in a chain the workspace route takes without the `cd`.
pub(super) fn program_after_cd(projected: &str, workspace: &Path) -> bool {
    cd::split_cd(projected).is_some_and(|(word, rest)| {
        folder_below(word, workspace).is_some_and(|folder| {
            readers::python_alone_or_chained(rest, Some(&folder)) && cd::split_cd(rest).is_none()
        })
    })
}

/// Whether the sandbox, which runs `command` from `workspace`, finds the
/// program where [`contained`] judged it: after a `cd` into a folder of
/// `workspace` and a lead it takes there.
pub(super) fn runs_in(projected: &str, command: &str, workspace: &Path) -> bool {
    let (Some((word, rest)), Some((_, program))) = (cd::split_cd(projected), cd::split_cd(command))
    else {
        return false;
    };
    program_after_cd(projected, workspace)
        && folder_below(word, workspace).is_some_and(|folder| {
            !fed::imports_only_from(program, rest, workspace, &folder)
                && (fed::python_alone(rest, Some(&folder))
                    || readers::lead_runs_in(rest, program, &folder))
        })
}

/// The real folder `word` names when that is below `workspace`, or `workspace`
/// itself by its absolute path. A relative word is read from the workspace
/// root, where the sandbox starts without a `CDPATH`. A word with `..` is not
/// taken, because the shell's `cd` drops the name before it even when that
/// name is a link.
fn folder_below(word: &str, workspace: &Path) -> Option<PathBuf> {
    let path = Path::new(word);
    if word.is_empty()
        || word.starts_with(['~', '-'])
        || path
            .components()
            .any(|part| part == std::path::Component::ParentDir)
    {
        return None;
    }
    let root = std::fs::canonicalize(workspace).ok()?;
    let folder = std::fs::canonicalize(workspace.join(path)).ok()?;
    let taken = folder.starts_with(&root) && (folder != root || path.is_absolute());
    (taken && folder.is_dir()).then_some(folder)
}

#[cfg(test)]
#[path = "workspace_redirects_subfolder_tests.rs"]
mod tests;
