//! Read the command list and its saved-status/report forms.

use super::groups::{braces_unquoted, items_joined, Item};
use super::roots::{rooted, sibling_candidate};
use super::{
    control, heredoc, heredoc_after_list, heredoc_before_list, home_bun, inline, lex_globbed,
    list_then_python, notes, python_heredoc, python_then_list, settings,
    without_inherited_pythonpath, Action, Chain, Link, Reading, Step, Token, MAX_STEPS,
};
use std::path::Path;

pub(super) fn split_in(
    command: &str,
    workspace: &Path,
    home: Option<&str>,
    reading: Reading,
    need_run: bool,
) -> Option<Chain> {
    if reading == Reading::Boxed {
        // `NAME=value; LIST` is the list with the value written out, which is
        // the text the hook judges for it (`windows_settings`).
        if let Some(list) = super::written_out(command) {
            return split_in(&list, workspace, home, reading, need_run);
        }
        if let Some(chain) = notes::with_notes(command, workspace, home, need_run) {
            return Some(chain);
        }
        if let Some(chain) =
            super::heredoc_opening::more_on_the_line(command, workspace, home, need_run)
        {
            return Some(chain);
        }
        if let Some(chain) = super::lines::joined(command)
            .and_then(|list| listed(&list, workspace, home, reading, need_run))
        {
            return Some(chain);
        }
    }
    // A `for` over literal words is the body written out once per word. Such a
    // list may hold no tool run: the shell's loop is what the generic review
    // cannot prove, and each step it expands to is one the sink answers.
    if let Some(expanded) = control::for_loop(command) {
        return split_in(&expanded, workspace, home, reading, false);
    }
    // An `if` whose test names a file of the workspace is answered now, and
    // the list is the body when the test holds.
    if let Some(body) = control::branch(command, workspace) {
        return split_in(&body, workspace, home, reading, need_run);
    }
    // `<run> > /tmp/<log> && echo <ok> || echo <failed>`: the report is the
    // sink's own line after the run, so it hangs on the run whose scratch log
    // the sink writes. Any other report keeps the shape the list had.
    if let Some(chain) = scratch_report_chain(command, workspace, home, reading, need_run) {
        return Some(chain);
    }
    if let Some(head) = saved_status(command) {
        return saved_status_chain(&head, workspace, home, reading, need_run);
    }
    if let Some(own) = without_inherited_pythonpath(command) {
        return split_in(&own, workspace, home, reading, need_run);
    }
    let command = home_bun::marked(command, home)?;
    let command = command.as_str();
    if let Some(argv) = settings::heredoc_argv(command) {
        return python_heredoc(argv, workspace, home);
    }
    if let Some((head, link, heredoc)) = heredoc_after_list(command) {
        return list_then_python(head, link, heredoc, workspace, home, reading)
            .or_else(|| heredoc::among_steps(command, workspace, home, reading));
    }
    if let Some((heredoc, tail)) = heredoc_before_list(command) {
        return python_then_list(heredoc, &tail, workspace, home, reading);
    }
    if let Some(chain) = heredoc::among_steps(command, workspace, home, reading) {
        return Some(chain);
    }
    listed(command, workspace, home, reading, need_run)
}

/// A command list that holds no heredoc, read as its steps.
pub(super) fn listed(
    command: &str,
    workspace: &Path,
    home: Option<&str>,
    reading: Reading,
    need_run: bool,
) -> Option<Chain> {
    // An unquoted pattern is read as written only where [`rooted`] proves it
    // matches nothing, so the shell hands it over unchanged.
    let (tokens, exact, only_globs) = lex_globbed(command).ok()?;
    if !only_globs || tokens.is_empty() || !braces_unquoted(command, &tokens) {
        return None;
    }
    let globbed = !exact;
    let items = items_joined(&tokens, reading == Reading::Boxed)?;
    let commands: Vec<(Link, &[Token])> = items
        .iter()
        .filter_map(|item| match item {
            Item::Command(link, tokens) => Some((*link, *tokens)),
            _ => None,
        })
        .collect();
    if !home_bun::marks_only_start_commands(&tokens, &commands) {
        return None;
    }
    let workspace = std::fs::canonicalize(workspace).ok()?;
    let mut roots = vec![workspace.clone()];
    // A subshell puts back the directory it started in. Rooted at a sibling,
    // the planner would start there rather than in the workspace the shell
    // starts in, so a step after the subshell would run in the wrong
    // directory. Such a chain is read from the workspace only.
    let subshell = items
        .iter()
        .any(|item| matches!(item, Item::Open { subshell: true }));
    if let Some(root) = (!subshell)
        .then(|| sibling_candidate(&commands, &workspace, home))
        .flatten()
    {
        if !roots.contains(&root) {
            roots.push(root);
        }
    }
    roots.into_iter().find_map(|root| {
        let folders = (root.as_path(), workspace.as_path());
        rooted(&items, folders, home, reading, need_run, globbed)
            .filter(|chain| inline::stands_alone(command, chain, &commands, globbed))
    })
}

/// The word [`saved_status`] puts in place of `NAME=$?`. A command that
/// already holds it is not read.
pub(super) const SAVE_STATUS: &str = "__hol_guard_save_status__";

/// `<run> > /tmp/<log> [2>&1] && echo <ok> || echo <failed>`, read as the run
/// with the report as its output labels. `None` for any other list, which is
/// then read as the steps it holds.
fn scratch_report_chain(
    command: &str,
    workspace: &Path,
    home: Option<&str>,
    reading: Reading,
    need_run: bool,
) -> Option<Chain> {
    let (head, report) = crate::pretool::sink_peel::report_arms(command)?;
    let mut chain = split_in(&head, workspace, home, reading, need_run)?;
    // Only `cd` steps may come before it: the arm the shell reaches depends on
    // every step the report follows, and a `cd` the planner resolved cannot
    // fail.
    let (last, before) = chain.steps.split_last_mut()?;
    if !before
        .iter()
        .all(|step| matches!(step.action, Action::Enter { .. }))
    {
        return None;
    }
    let Action::Run(run) = &mut last.action else {
        return None;
    };
    if !run.scratch_log || run.output.is_some() {
        return None;
    }
    run.output = Some(report);
    Some(chain)
}

/// `<list>; NAME=$?; <list>; exit $NAME` with the save and the exit taken out
/// of the text: the save becomes the lone word [`SAVE_STATUS`], and the
/// `; exit $NAME` ending the command is dropped, for [`saved_status_chain`] to
/// put back as the last step.
///
/// `NAME=$?` and `exit $NAME` are the only `$` in the command, so nothing
/// else expands, and each stands between `;` separators as a command of its
/// own. A `#` would start a comment the shell drops, and a heredoc body could
/// hold either text, so neither is read.
pub(super) fn saved_status(command: &str) -> Option<String> {
    if command.contains(SAVE_STATUS)
        || command.contains(['#', '\n'])
        || command.contains("<<")
        || command.matches('$').count() != 2
    {
        return None;
    }
    let trimmed = command.trim_end();
    let dollar = trimmed.rfind('$')?;
    let name = &trimmed[dollar + 1..];
    let valid = name
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    let spaced = &trimmed[..dollar];
    let before_name = spaced.trim_end_matches([' ', '\t']);
    if !valid || before_name.len() == spaced.len() {
        return None;
    }
    let head = before_name
        .strip_suffix("exit")?
        .trim_end_matches([' ', '\t'])
        .strip_suffix(';')?;
    let save = format!("{name}=$?");
    let at = head.find(&save)?;
    let (left, right) = (&head[..at], &head[at + save.len()..]);
    let left = left.trim_end_matches([' ', '\t']);
    let right = right.trim_start_matches([' ', '\t']);
    if !left.ends_with(';') || left.ends_with(";;") || !right.starts_with(';') {
        return None;
    }
    Some(format!("{left} {SAVE_STATUS} {right}"))
}

/// The chain of a [`saved_status`] command: the list read as usual, holding
/// exactly one save joined by `;`, then the exit that ends with its status.
fn saved_status_chain(
    head: &str,
    workspace: &Path,
    home: Option<&str>,
    reading: Reading,
    need_run: bool,
) -> Option<Chain> {
    let mut chain = split_in(head, workspace, home, reading, need_run)?;
    let saves: Vec<&Step> = chain
        .steps
        .iter()
        .filter(|step| matches!(step.action, Action::SaveStatus))
        .collect();
    if saves.len() != 1 || saves[0].link != Link::Then || chain.steps.len() >= MAX_STEPS {
        return None;
    }
    chain.steps.push(Step {
        link: Link::Then,
        action: Action::ExitSaved,
    });
    Some(chain)
}
