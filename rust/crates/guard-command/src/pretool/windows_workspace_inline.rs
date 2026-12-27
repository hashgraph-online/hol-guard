//! `python3 -c <source>` as a step of a list only the workspace sandbox reads.
//!
//! On its own such a run keeps the route it had. After a `cd`, or beside other
//! steps, the read-only route does not take it, so the list is read here and
//! the hook judges the source as it judges a heredoc's.

use super::heredoc::starts_with_find;
use super::package::answers_no_project;
use super::{one_copy_runs, Action, Chain, Link, Program};
use crate::command_tokens::windows_backslash_escapes;
use crate::pretool::sink_peel::Token;

/// Whether the program is Python typed into the command, with no settings.
pub(super) fn typed(program: &Program) -> bool {
    matches!(program, Program::Python { environment, .. } if environment.is_empty())
}

/// Whether a list without a heredoc runs Python typed into the command,
/// whatever its settings and wherever its output goes.
pub(super) fn any(chain: &Chain) -> bool {
    chain.steps.iter().any(|step| {
        matches!(&step.action, Action::Run(run)
            if matches!(run.program, Program::Python { .. }))
    })
}

/// Whether such a program is the only one the list starts beside plain
/// readers. It may write a file another program would load, create a name a
/// pattern or a `find` of the list would then reach, or move the folder a
/// later `cd` enters, or the project a package command names. No reading of
/// the list as it stands now shows that.
///
/// A command that is nothing but the program keeps the route it had, and so
/// does one with a backslash the shell drops and this reader keeps.
pub(super) fn stands_alone(
    command: &str,
    chain: &Chain,
    commands: &[(Link, &[Token])],
    globbed: bool,
) -> bool {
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
    // A saved output or a setting in front already had a route of its own.
    let plain = chain.steps.iter().any(|step| {
        matches!(&step.action, Action::Run(run)
            if run.redirect.is_none() && typed(&run.program))
    });
    programs == 1
        && (commands.len() > 1 || !plain)
        && !globbed
        && !keeps_a_backslash(command)
        && !chain
            .steps
            .iter()
            .any(|step| matches!(step.action, Action::Host(_)))
        && !commands.iter().any(|(_, tokens)| starts_with_find(tokens))
        && !planned_from_files_after(chain)
        && one_copy_runs(chain)
}

/// Whether `action` was planned from the files as they are before the list
/// runs, so that a program earlier in the list could make it another one: a
/// `cd`, a failure read from a missing file, or a filter no project matched.
pub(super) fn planned_from_files(action: &Action) -> bool {
    matches!(action, Action::Enter { .. } | Action::Fail { .. }) || answers_no_project(action)
}

/// Whether such a step comes after the typed program.
fn planned_from_files_after(chain: &Chain) -> bool {
    chain
        .steps
        .iter()
        .skip_while(|step| {
            !matches!(&step.action, Action::Run(run)
                if matches!(run.program, Program::Python { .. }))
        })
        .any(|step| planned_from_files(&step.action))
}

/// Whether `command` has a backslash outside quotes that the words keep as a
/// path separator. Git Bash drops it, so Python would get another text.
fn keeps_a_backslash(command: &str) -> bool {
    let characters: Vec<char> = command.chars().collect();
    let mut quote = None;
    let mut index = 0;
    while let Some(&character) = characters.get(index) {
        match (quote, character) {
            (None, '\\') if !windows_backslash_escapes(&characters, index) => return true,
            (None | Some('"'), '\\') => index += 1,
            (None, '\'' | '"') => quote = Some(character),
            (Some(open), _) if open == character => quote = None,
            _ => {}
        }
        index += 1;
    }
    false
}

#[cfg(test)]
#[path = "windows_workspace_inline_tests.rs"]
mod tests;
