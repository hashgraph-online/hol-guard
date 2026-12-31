//! A list of host steps around one workspace Python script that only reads.
//!
//! On its own such a script runs in the read-only sandbox, which keeps none of
//! its writes. A Git command or a `printf` beside it runs on the host only once
//! it is allowed on its own, and is no reason to give the script more, so the
//! planner starts it there too. The hook and the planner both ask here: what
//! the hook let in is what the planner starts.
use super::super::script_content::{read_only::read_only, Language};
use super::{Action, Chain, Program, Run};

/// The one script of `chain` when every other step is a host step and nothing
/// takes the script's output, or `None`. The script is read again on each
/// call; one that no longer only reads is not returned.
pub fn read_only_script(chain: &Chain) -> Option<&Run> {
    let mut scripts = chain.steps.iter().filter_map(|step| match &step.action {
        Action::Host(_) => None,
        action => Some(action),
    });
    let (Some(Action::Run(run)), None) = (scripts.next(), scripts.next()) else {
        return None;
    };
    // With a folder of its own to import from it is not the script as judged
    // alone.
    let Program::PythonScript {
        script,
        python_path: None,
        ..
    } = &run.program
    else {
        return None;
    };
    let plain = run.arguments.is_empty()
        && run.output.is_none()
        && run.redirect.is_none()
        && !run.scratch_log
        && chain.steps.len() > 1;
    (plain && read_only(Language::Python, &run.cwd.join(script))).then_some(run)
}
