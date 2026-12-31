//! Where a list the step reader followed starts its fed Python program.

use super::super::super::super::script_content::fed_folder::{self, Held};
use super::super::super::super::windows_workspace::{self, Action, Chain, Program};
use super::super::super::super::PathContext;
use std::path::{Path, PathBuf};

/// While held, the screens look for what the list's one fed Python program
/// imports in the folder the list starts it in.
pub(in super::super) fn follow_fed_program(text: Option<&str>, context: PathContext<'_>) -> Held {
    let chain = text
        .zip(context.cwd)
        .filter(|_| cfg!(windows))
        .and_then(|(text, cwd)| {
            windows_workspace::split_boxed(text, Path::new(cwd), context.home_dir)
        });
    fed_folder::hold(chain.as_ref().and_then(fed_program_folder))
}

/// The folder the list starts its one Python program in. A list with another
/// program has none: that program could change what this one imports.
fn fed_program_folder(chain: &Chain) -> Option<PathBuf> {
    let mut programs = chain.steps.iter().filter_map(|step| match &step.action {
        Action::Enter { .. }
        | Action::Print { .. }
        | Action::PrintStatus { .. }
        | Action::SaveStatus
        | Action::ExitSaved
        | Action::List { .. }
        | Action::Fail { .. } => None,
        Action::Run(run)
            if matches!(run.program, Program::Reader { .. }) && run.redirect.is_none() =>
        {
            None
        }
        action => Some(action),
    });
    match (programs.next(), programs.next()) {
        (Some(Action::Run(run)), None) if matches!(run.program, Program::Python { .. }) => {
            Some(run.cwd.clone())
        }
        _ => None,
    }
}
