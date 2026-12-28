//! Commands with leading settings (`PORT=4173 vitest run`).
//!
//! A setting that is not inert keeps a command from settling below review on
//! the host, because Guard judged the command without it, and the read-only
//! profiles run only the bare program. The workspace sandbox runs the exact
//! text instead: its launcher re-derives the shape from those bytes, settings
//! included, and the sandbox bounds whatever a setting changes (no network,
//! no home, credentials denied). Settings that can swap the program, its
//! loader or its credentials never reach this path.
use super::{mark_contained, workspace_admissible, PathContext};
use guard_contracts::{GuardExecutionEnvironmentV1, PreToolResultV1};
use std::path::Path;

/// Whether the verdict for the full command, settings included and judged
/// without the extension controls, leaves the contained verdict for the
/// command without them to stand. It must settle at review or below, as any
/// command the sandbox takes does. The one stronger answer it may carry is the
/// Git execution-context floor (`PYTHONPATH=. pytest -q && git status`): that
/// floor exists because a configured Git helper could run unsandboxed, and the
/// workspace route already lifts it the same way for the command without its
/// settings, since inside the sandbox the configuration is write-denied and
/// any helper runs contained. The floor only replaces a verdict that was at
/// review or below, so nothing stronger hides behind it.
pub(in crate::pretool) fn settings_carry_admits(raw: &PreToolResultV1) -> bool {
    matches!(raw.minimum_action.as_str(), "allow" | "warn" | "review")
        || (raw.minimum_action == "require-reapproval"
            && raw.reason_code == "native_git_execution_context_review")
}

/// Move `projected`, the contained verdict for `command` without its
/// settings (`projected_command`), to the workspace sandbox when its launcher
/// admits `command` as written and `sandbox_host` says this hook runs the
/// workspace sandbox (`host_eligible`). `entry_serves` says contained entry is
/// on for this call. Returns whether it did.
pub(in crate::pretool) fn carry_settings(
    projected: &mut PreToolResultV1,
    command: &str,
    projected_command: &str,
    context: PathContext<'_>,
    execution_environment: Option<&GuardExecutionEnvironmentV1>,
    sandbox_host: bool,
    entry_serves: bool,
) -> bool {
    let contained = projected.minimum_action == "sandbox-required"
        && projected.reason_code.starts_with("native_")
        && projected.reason_code.ends_with("_containment_required");
    let plain_python =
        plain_python_behind_local_path(projected, command, projected_command, context);
    if !(contained || plain_python) || projected.action.sensitive_target || !sandbox_host {
        return false;
    }
    // `src:$PYTHONPATH` keeps the value the session exports, which Guard
    // never saw. The Unix workspace sandbox starts the shell with only the
    // entries of that value inside the workspace, less any that holds a
    // `sitecustomize` or `usercustomize` module Python would run unscanned at
    // startup, so the program reads only modules its imports name. Deciding on whether one is exported would
    // also split the hook from the sink: a harness can export one into each
    // shell it starts (Oh My Pi's touch hook) and not into the hook, and the
    // sink re-asks with the shell's environment. The Windows planner drops
    // the value instead, so an exported one keeps the review there.
    if cfg!(windows)
        && crate::native_command_controls::literal_inherited_pythonpath(command.trim()).is_some()
        && inherited_pythonpath_exported(execution_environment)
    {
        return false;
    }
    // A `PYTHONPATH` adds directories the program imports from, which the
    // command without its settings never read. A module found there that
    // needs what the sandbox withholds, or reads what it leaves open, keeps
    // the review of the command as sent.
    if crate::pretool::script_content::fed::text_needs_withheld_past_loopback(command, context)
        || crate::pretool::script_content::text_names_system_file(command, context)
    {
        return false;
    }
    // Windows runs no shell in its sandbox: the planner reads the command as
    // sent, settings included, into steps, and checks its root against the
    // workspace and home itself; the same content checks the chain gate
    // applies to the command without its settings apply to it. The shell
    // workspace check below has no Windows form, so this comes first, and
    // only for the plain workspace route, whose runner gate the planner
    // already applies, or for a lone Python program the command without its
    // settings already proved read-only (`PYTHONPATH=src python3 -c ...`),
    // or for a lone pytest run the read-only pytest route claimed.
    if cfg!(windows) {
        let admitted = windows_carry_admits(projected, command, context, plain_python)
            || (entry_serves
                && windows_entry_carry_admits(projected, command, context, execution_environment));
        if admitted {
            mark_contained(projected);
        }
        return admitted;
    }
    let home = context.home_dir.map(Path::new);
    // After a `cd` into a sibling repository the sandbox starts at that
    // repository's root, as it does for the command without its settings.
    let root = sibling_root(command, context);
    let Some(workspace) = root
        .as_deref()
        .or(context.cwd.map(Path::new))
        .and_then(|cwd| workspace_admissible(cwd, home))
    else {
        return false;
    };
    // A narrower profile claimed the command before the workspace route could
    // apply its runner gate, so the upgrade applies that gate here.
    if projected.reason_code != super::REASON
        && !super::runner::runners_admitted(projected_command, &workspace, home)
    {
        return false;
    }
    let admitted =
        super::super::workspace_git_environment::session_git_variables(execution_environment)
            .and_then(|variables| {
                super::super::workspace_git_config::workspace_write_denials(
                    &workspace, home, &variables,
                )
            })
            .is_some()
            && exact_shape(command, &workspace);
    if admitted {
        mark_contained(projected);
    }
    admitted
}

/// Whether the Windows branch of [`carry_settings`] moves `projected` to the
/// workspace sandbox.
fn windows_carry_admits(
    projected: &PreToolResultV1,
    command: &str,
    context: PathContext<'_>,
    plain_python: bool,
) -> bool {
    // A launch refused this call, so it is reviewed.
    !super::entry::windows::call_refused()
        && (projected.reason_code == super::REASON
            || plain_python
            || lone_pytest_behind_local_path(projected, command, context))
        && super::windows_settings_admitted(projected, command, context)
}

/// Whether contained entry takes `command`, a list whose Python script has a
/// `PYTHONPATH` in front of it. Entry judged the list without the setting,
/// and never sees the text as sent, so what the setting can change is asked
/// here: whether the launch can run the text, and what the script imports.
fn windows_entry_carry_admits(
    projected: &PreToolResultV1,
    command: &str,
    context: PathContext<'_>,
    execution_environment: Option<&GuardExecutionEnvironmentV1>,
) -> bool {
    use crate::pretool::windows_workspace::{Action, Program};
    if projected.reason_code != super::REASON
        && projected.reason_code != "native_python_eval_readonly_containment_required"
    {
        return false;
    }
    let _screens = super::entry::budget::begin();
    // None when a launch refused the call before.
    let Some(chain) = super::entry::windows::launch_chain(context, command) else {
        return false;
    };
    // Nothing ties a saved file to the one checked here.
    if chain
        .steps
        .iter()
        .any(|step| matches!(&step.action, Action::Run(run) if run.redirect.is_some()))
    {
        return false;
    }
    let behind_a_setting = chain.steps.iter().any(|step| {
        matches!(
            &step.action,
            Action::Run(run) if matches!(
                run.program,
                Program::PythonScript { python_path: Some(_), .. }
            )
        )
    });
    let Some(model) = behind_a_setting
        .then(|| super::posix_model(command))
        .flatten()
    else {
        return false;
    };
    let mut scratch = projected.clone();
    !super::credential_names::names_credential_path(&model, &chain.root)
        && !super::windows_list_keeps_review(
            &mut scratch,
            &model,
            &chain,
            command,
            context,
            execution_environment,
        )
        && !super::windows_set_scripts_keep_review(&mut scratch, &chain, context)
        && !super::entry::budget::spent()
}

/// Whether `command` is one virtual-environment pytest run behind a
/// `PYTHONPATH` of one workspace folder (`PYTHONPATH=. .venv/bin/pytest -q`)
/// that the read-only pytest route claimed without its setting. On a real
/// Windows virtual environment that route claims the run before the plain
/// workspace route can, so without this the setting alone kept a review the
/// bare command never had. The planner reads the setting, checks the folder
/// stays in the workspace, and the sink runs that one pytest step contained;
/// any other setting, folder or second step is not read here.
fn lone_pytest_behind_local_path(
    projected: &PreToolResultV1,
    command: &str,
    context: PathContext<'_>,
) -> bool {
    use crate::pretool::windows_workspace::{split, Action, Program};
    projected.reason_code == "native_pytest_readonly_containment_required"
        && context
            .cwd
            .and_then(|cwd| split(command, Path::new(cwd), context.home_dir))
            .is_some_and(|chain| match chain.steps.as_slice() {
                [step] => matches!(
                    &step.action,
                    Action::Run(run) if matches!(
                        run.program,
                        Program::Pytest { python_path: Some(_), .. }
                    )
                ),
                _ => false,
            })
}

/// Whether `command` is a Python run Guard lets run directly once its
/// settings are removed (`projected_command`), behind nothing but a
/// `PYTHONPATH` of directories inside the working directory, relative or
/// absolute (`PYTHONPATH=src python3 -c 'print(1)'`). The setting only adds places the
/// program imports from, so the workspace sandbox, which runs the text as
/// sent, holds the run without a review. The callers' import scan still
/// keeps the review when a module there needs what the sandbox withholds.
fn plain_python_behind_local_path(
    projected: &PreToolResultV1,
    command: &str,
    projected_command: &str,
    context: PathContext<'_>,
) -> bool {
    matches!(projected.minimum_action.as_str(), "allow" | "warn")
        && crate::native_command_controls::local_pythonpath(
            command.trim(),
            context.cwd.map(Path::new),
        )
        .is_some_and(|(_, program)| {
            program == projected_command.trim()
                && program
                    .split_whitespace()
                    .next()
                    .and_then(|word| word.rsplit('/').next())
                    .is_some_and(|name| matches!(name, "python" | "python3"))
        })
}

/// Whether the session the hook runs for may export a `PYTHONPATH`. The
/// execution environment names the variables it exports; without one, this
/// process's own environment stands in for it, and an invalid one counts as
/// exporting it.
pub(super) fn inherited_pythonpath_exported(
    environment: Option<&GuardExecutionEnvironmentV1>,
) -> bool {
    match environment {
        // A stamp without a valid shape is unavailable, so the names it
        // carries prove nothing: read the session as exporting one.
        Some(environment) if !environment.has_valid_shape() => true,
        Some(environment) => environment
            .environment_names
            .iter()
            .any(|name| name.eq_ignore_ascii_case("PYTHONPATH")),
        None => std::env::var_os("PYTHONPATH").is_some_and(|value| !value.is_empty()),
    }
}

/// The sibling repository root the sink runs `command` from, if any.
fn sibling_root(command: &str, context: PathContext<'_>) -> Option<std::path::PathBuf> {
    let model = crate::parse_command(&crate::CommandModelRequestV1 {
        command: command.to_owned(),
        dialect: "posix".into(),
        transport: "shell_string".into(),
        extraction_provenance: "pre-tool-generic".into(),
    })
    .ok()?;
    super::sibling::sibling_run(&model, context).map(|(root, _)| root)
}

#[cfg(unix)]
fn exact_shape(command: &str, workspace: &Path) -> bool {
    crate::pretool::workspace_exact_shape(command, workspace).is_some()
}

#[cfg(not(unix))]
fn exact_shape(_command: &str, _workspace: &Path) -> bool {
    false
}

#[cfg(test)]
#[path = "workspace_contained_settings_tests.rs"]
mod tests;
