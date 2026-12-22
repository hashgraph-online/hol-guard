//! Paths outside the workspace (D1, D7) and existing work inside it that a
//! command would delete or overwrite (D5).

use super::super::Call;
use crate::{CanonicalCommandV1, CommandSegmentV1};
use std::path::{Path, PathBuf};

/// Whether a segment names something outside `workspace` that the ordinary
/// read rules do not already allow. `folders` are those a segment may run
/// in, and `depth` is how far the first of them sits below the workspace.
pub(super) fn reaches_outside(
    model: &CanonicalCommandV1,
    workspace: &Path,
    folders: &[PathBuf],
    depth: usize,
) -> bool {
    use super::super::super::{cwd, reach};
    let settled = reach::Settled {
        temp_fixed: !reach::rebinds_private_temp(&model.normalized_text),
        home_fixed: !model.normalized_text.contains("HOME"),
        granted_script: None,
        granted_reads: &[],
    };
    let below = cwd::depths(model, workspace);
    model.segments.iter().enumerate().any(|(index, segment)| {
        segment.executable.is_some()
            && reach::reaches_outside(
                segment,
                &super::program_name(segment),
                workspace,
                &settled,
                below.get(index).copied().unwrap_or(0) + depth,
            )
    }) || leaves_by_link(model, workspace, folders)
}

/// Whether a relative name, read from a folder a segment may run in, is a
/// link that resolves outside the workspace.
fn leaves_by_link(model: &CanonicalCommandV1, workspace: &Path, folders: &[PathBuf]) -> bool {
    let Ok(root) = workspace.canonicalize() else {
        return true;
    };
    let targets = overwritten(&model.normalized_text);
    model
        .segments
        .iter()
        .flat_map(|segment| segment.arguments.iter())
        .chain(targets.iter())
        .map(|word| unquoted(word))
        .filter(|word| !word.is_empty() && !word.starts_with(['-', '/', '~']))
        .any(|word| {
            folders.iter().any(|folder| {
                folder
                    .join(word)
                    .canonicalize()
                    .is_ok_and(|real| !real.starts_with(&root))
            })
        })
}

/// Add the existing files the redirections of `text` would replace.
pub(super) fn collect_redirect_losses(
    text: &str,
    folders: &[PathBuf],
    at_risk: &mut Vec<(PathBuf, String)>,
) -> bool {
    collect(overwritten(text), folders, at_risk)
}

/// The targets `text` redirects output over. `>>` and `2>>` only add, and
/// `>&2` names a descriptor.
fn overwritten(text: &str) -> Vec<String> {
    let characters: Vec<char> = text.chars().collect();
    let (mut single, mut double, mut at) = (false, false, 0);
    let mut targets = Vec::new();
    while let Some(&current) = characters.get(at) {
        at += 1;
        match current {
            '\\' if !single => at += 1,
            '\'' if !double => single = !single,
            '"' if !single => double = !double,
            '>' if !single && !double => {
                match characters.get(at) {
                    Some('>') => {
                        at += 1;
                        continue;
                    }
                    Some('&')
                        if characters
                            .get(at + 1)
                            .is_some_and(|next| next.is_ascii_digit() || *next == '-') =>
                    {
                        continue;
                    }
                    Some('|' | '&') => at += 1,
                    _ => {}
                }
                while characters.get(at).is_some_and(|c| c.is_whitespace()) {
                    at += 1;
                }
                let mut quote = None;
                let mut word = String::new();
                while let Some(&next) = characters.get(at) {
                    match quote {
                        Some(open) if next == open => quote = None,
                        Some(_) => word.push(next),
                        None if matches!(next, '\'' | '"') => quote = Some(next),
                        None if next.is_whitespace() || ";|&<>()".contains(next) => break,
                        None => word.push(next),
                    }
                    at += 1;
                }
                targets.push(word);
            }
            _ => {}
        }
    }
    targets
}

/// Add the existing files `segment` would delete or overwrite to `at_risk`.
/// `true` when which files those are cannot be told.
pub(super) fn collect_losses(
    name: &str,
    segment: &CommandSegmentV1,
    folders: &[PathBuf],
    at_risk: &mut Vec<(PathBuf, String)>,
) -> bool {
    let arguments: Vec<&str> = segment.arguments.iter().map(String::as_str).collect();
    let lost = match super::outputs::lost(name, &arguments, folders) {
        Some(lost) => lost,
        None => return true,
    };
    collect(lost, folders, at_risk)
}

fn collect(lost: Vec<String>, folders: &[PathBuf], at_risk: &mut Vec<(PathBuf, String)>) -> bool {
    for operand in lost {
        let operand = unquoted(&operand);
        // The sandbox's own scratch folder and the standard devices hold no work.
        if operand.starts_with("$TMPDIR")
            || operand.starts_with("${TMPDIR}")
            || operand.starts_with("/dev/")
            || operand.is_empty()
        {
            continue;
        }
        if operand.contains(['*', '?', '[', '{', '$', '`']) {
            return true;
        }
        for folder in folders {
            if folder.join(operand).symlink_metadata().is_ok() {
                at_risk.push((folder.clone(), operand.to_owned()));
            }
        }
    }
    false
}

pub(super) fn unquoted(word: &str) -> &str {
    word.trim_matches(['"', '\''])
}

/// Whether the existing files a command would replace hold work. A file in a
/// private temporary folder outside the workspace holds none. One ignore
/// query is made at most: more than one file, or a query that fails, keeps
/// the review.
pub(super) fn loses_work(
    mut at_risk: Vec<(PathBuf, String)>,
    call: &Call<'_>,
    workspace: &Path,
) -> bool {
    at_risk.retain(|(folder, operand)| !private_scratch(&folder.join(operand), call, workspace));
    at_risk.sort();
    at_risk.dedup();
    match at_risk.as_slice() {
        [] => false,
        [(folder, operand)] => folder.to_str().is_none_or(|folder| {
            let context = crate::pretool::PathContext {
                cwd: Some(folder),
                ..call.context
            };
            !super::super::super::removal::ignored(context, call.execution_environment, operand)
        }),
        _ => true,
    }
}

fn private_scratch(path: &Path, call: &Call<'_>, workspace: &Path) -> bool {
    let (Ok(real), Ok(root)) = (path.canonicalize(), workspace.canonicalize()) else {
        return false;
    };
    !real.starts_with(root)
        && real.parent().is_some_and(|parent| {
            crate::pretool::git_routes::private_temporary_parent(parent, call.context)
        })
}
