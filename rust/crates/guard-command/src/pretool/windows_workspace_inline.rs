//! `python3 -c <source>` as a step of a list only the workspace sandbox reads.
//!
//! On its own such a run keeps the route it had. After a `cd`, or beside other
//! steps, the read-only route does not take it, so the list is read here and
//! the hook judges the source as it judges a heredoc's.

use super::{one_copy_runs, word, Action, Chain, Link, Program, Run};
use crate::pretool::sink_peel::Token;

/// Where the program text stands in the words of `python3 [flags] -c <source>`.
pub(super) fn source(words: &[&str]) -> Option<usize> {
    if !matches!(*words.first()?, "python3" | "python") {
        return None;
    }
    let command: Vec<String> = words.iter().map(|word| (*word).to_owned()).collect();
    let flag = crate::contained_argv::python_runtime_args(&command)?.len() + 1;
    (words.get(flag) == Some(&"-c") && words.len() == flag + 2).then_some(flag + 1)
}

/// Whether the run is Python typed into the command, with no settings and no
/// file that takes its output.
fn typed(run: &Run) -> bool {
    matches!(&run.program, Program::Python { environment, .. } if environment.is_empty())
        && run.redirect.is_none()
}

/// Whether a list without a heredoc runs such a program.
pub(super) fn any(chain: &Chain) -> bool {
    chain
        .steps
        .iter()
        .any(|step| matches!(&step.action, Action::Run(run) if typed(run)))
}

/// Whether such a program is the only one the list starts beside plain
/// readers. It may write a file another program would load, or create a name a
/// pattern or a `find` of the list would then reach, and no reading of the
/// list as it stands now shows that.
pub(super) fn stands_alone(chain: &Chain, commands: &[(Link, &[Token])], globbed: bool) -> bool {
    if !any(chain) {
        return true;
    }
    let programs = chain
        .steps
        .iter()
        .filter(|step| {
            matches!(&step.action, Action::Run(run) if !matches!(run.program, Program::Reader { .. }))
        })
        .count();
    programs == 1
        && !globbed
        && !chain
            .steps
            .iter()
            .any(|step| matches!(step.action, Action::Host(_)))
        && !commands
            .iter()
            .any(|(_, tokens)| tokens.first().is_some_and(|first| word(first) == "find"))
        && one_copy_runs(chain)
}

#[cfg(test)]
#[path = "windows_workspace_inline_tests.rs"]
mod tests;
