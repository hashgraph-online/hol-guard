//! The Windows workspace gate: the chain the Windows planner reads, admitted
//! to the workspace sandbox when every check the other hosts apply passes.
use super::super::windows_workspace;
use super::*;

/// Admit a command list the Windows sink can step. `split` is the planner's
/// own reading, so a list admitted here is one the runtime plans.
#[allow(clippy::too_many_arguments)]
pub(super) fn windows_chain(
    result: &mut PreToolResultV1,
    model: &CanonicalCommandV1,
    controls: &CompiledNativeCommandControls,
    context: PathContext<'_>,
    cwd: &str,
    command_text: Option<&str>,
    execution_environment: Option<&GuardExecutionEnvironmentV1>,
    package: bool,
) {
    let Some(text) = command_text else {
        return;
    };
    let Some(chain) = windows_workspace::split(text, Path::new(cwd), context.home_dir) else {
        return;
    };
    if windows_workspace::cargo_step::has_unstartable_build(&chain) {
        return;
    }
    // A package-manager command is admitted only as steps that start a tool
    // the workspace installed under Node, or report that a selector matched no
    // project. The planner reads no install, one-shot execution or registry
    // verb, so nothing here fetches a package.
    if package
        && !chain.steps.iter().all(|step| match &step.action {
            windows_workspace::Action::Enter { .. }
            | windows_workspace::Action::Print { .. }
            | windows_workspace::Action::Fail { .. } => true,
            windows_workspace::Action::Run(run) => matches!(
                run.program,
                windows_workspace::Program::Node { .. }
                    | windows_workspace::Program::Bun { .. }
                    | windows_workspace::Program::Shim { .. }
                    | windows_workspace::Program::Pytest { .. }
                    | windows_workspace::Program::Cargo { .. }
                    | windows_workspace::Program::Go
            ),
            _ => false,
        })
    {
        return;
    }
    // `bun <file>` starts a file the workspace installed, as `node <file>`
    // does; the package extension still marks Bun as a package manager. The
    // planner read every step, so no Bun install, registry or one-shot verb
    // is in the list, and the sandbox has no network to fetch one.
    // A planned `go build|test|vet` is local work the same way: Go names
    // itself a package manager, and the planner admitted only a module that
    // needs nothing from outside the root.
    let local_entry =
        !package && (runs_planned_local_entry(model, &chain) || runs_planned_go(model, &chain));
    if !extensions_contain(result, controls, model, package || local_entry)
        || credential_names::names_credential_path(model, &chain.root)
    {
        return;
    }
    // A removal keeps the review the sandbox gives it on other hosts: one that
    // takes the workspace, or recursively takes work Git does not ignore.
    let removes = chain
        .steps
        .iter()
        .any(|step| matches!(step.action, windows_workspace::Action::Remove { .. }));
    if windows_list_keeps_review(result, model, &chain, text, context, execution_environment)
        || (removes
            && (removal::destroys_workspace(result, model, &chain.root)
                || removal::loses_work(result, model, context, execution_environment)))
    {
        return;
    }
    mark_contained(result);
}

/// The checks on a list the step reader read that its text alone does not
/// answer. Contained entry asks them too.
pub(super) fn windows_list_keeps_review(
    result: &mut PreToolResultV1,
    model: &CanonicalCommandV1,
    chain: &windows_workspace::Chain,
    text: &str,
    context: PathContext<'_>,
    execution_environment: Option<&GuardExecutionEnvironmentV1>,
) -> bool {
    // The checks below read names as they are spelled. A list behind
    // `NAME=value` is judged with its values written out, never as sent: see
    // `windows_settings`.
    windows_workspace::written_out(text).is_some()
        // `src:$PYTHONPATH` keeps the value the session exports, which the
        // planner drops; an exported one keeps the review of the command as
        // sent, as the settings route does.
        || (crate::native_command_controls::literal_inherited_pythonpath(text.trim()).is_some()
        && super::settings::inherited_pythonpath_exported(execution_environment))
        // The private copy does not withhold every file the read review holds:
        // a search widened past ignore rules keeps its review, as on other hosts.
        || context
            .cwd
            .is_none_or(|cwd| search_widening::widens_past_ignore_rules(model, Path::new(cwd)))
        || search_widening::widens_past_ignore_rules(model, &chain.root)
        || windows_content_keeps_review(result, model, text, context)
        || windows_python_steps_keep_review(result, model, chain, context)
        || windows_pytest_steps_keep_review(model, chain)
        // Last, because it may ask Git about the file.
        || entry::saves_over_work(chain, context, execution_environment)
}
