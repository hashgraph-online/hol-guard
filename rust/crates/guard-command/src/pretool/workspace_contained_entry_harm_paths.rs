//! Paths outside the workspace (D1, D7) and existing work inside it that a
//! command would delete or overwrite (D5).

use super::super::Call;
use super::losses::Losses;
use crate::{CanonicalCommandV1, CommandSegmentV1};
use std::path::{Path, PathBuf};

/// Whether a segment names something outside `workspace` that the ordinary
/// read rules do not already allow. `folders` are those a segment may run
/// in, `depth` is how far the first of them sits below the workspace, and
/// `scratch` is the one other folder the box is given to read.
pub(super) fn reaches_outside(
    model: &CanonicalCommandV1,
    workspace: &Path,
    folders: &[PathBuf],
    depth: usize,
    scratch: Option<&Path>,
) -> bool {
    use super::super::super::{cwd, reach};
    let read: Vec<(String, PathBuf)> = scratch
        .into_iter()
        .flat_map(|scratch| {
            let words = model.segments.iter().flat_map(|segment| &segment.arguments);
            words.filter_map(move |word| {
                let path = Path::new(word);
                let real = path.is_absolute().then(|| path.canonicalize().ok())??;
                real.starts_with(scratch).then(|| (word.clone(), real))
            })
        })
        .collect();
    let settled = reach::Settled {
        temp_fixed: !reach::rebinds_private_temp(&model.normalized_text),
        home_fixed: !model.normalized_text.contains("HOME"),
        granted: &[],
        granted_reads: &read,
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
    }) || leaves_by_link(model, workspace, folders, scratch)
        || climbs_out(model)
}

/// The same for the files a command writes that its model does not name.
pub(super) fn written_outside(
    targets: &[String],
    workspace: &Path,
    folders: &[PathBuf],
    scratch: Option<&Path>,
) -> bool {
    targets.iter().any(|word| climbs(word))
        || any_link_leaves(targets.iter(), workspace, folders, scratch)
}

/// Whether a name under the private folder or the devices walks back out.
fn climbs_out(model: &CanonicalCommandV1) -> bool {
    let targets = overwritten(&model.normalized_text);
    let words = model
        .segments
        .iter()
        .flat_map(|segment| segment.arguments.iter());
    words.chain(targets.iter()).any(|word| climbs(word))
}

fn climbs(word: &str) -> bool {
    let word = unquoted(word);
    ["$TMPDIR", "${TMPDIR}", "/dev/"]
        .iter()
        .any(|root| word.starts_with(root))
        && word.split('/').any(|part| unquoted(part) == "..")
}

/// Whether a relative name, read from a folder a segment may run in, is a
/// link that resolves outside the workspace.
fn leaves_by_link(
    model: &CanonicalCommandV1,
    workspace: &Path,
    folders: &[PathBuf],
    scratch: Option<&Path>,
) -> bool {
    let targets = overwritten(&model.normalized_text);
    let words = model
        .segments
        .iter()
        .flat_map(|segment| segment.arguments.iter());
    any_link_leaves(words.chain(targets.iter()), workspace, folders, scratch)
}

fn any_link_leaves<'a>(
    words: impl Iterator<Item = &'a String>,
    workspace: &Path,
    folders: &[PathBuf],
    scratch: Option<&Path>,
) -> bool {
    let Ok(root) = workspace.canonicalize() else {
        return true;
    };
    words
        .map(|word| unquoted(word))
        .filter(|word| !word.is_empty() && !word.starts_with(['-', '/', '~']))
        .any(|word| {
            folders
                .iter()
                .any(|folder| link_leaves(folder, word, &root, scratch))
        })
}

/// Whether `word`, or a folder on its way, is a link that resolves outside
/// `root` and `scratch`, or to nothing yet.
fn link_leaves(folder: &Path, word: &str, root: &Path, scratch: Option<&Path>) -> bool {
    let path = folder.join(word);
    path.ancestors()
        .take_while(|part| *part != folder)
        .any(|part| {
            let is_link = part
                .symlink_metadata()
                .is_ok_and(|found| found.file_type().is_symlink());
            match part.canonicalize() {
                Ok(real) => {
                    !real.starts_with(root)
                        && !scratch.is_some_and(|scratch| real.starts_with(scratch))
                }
                Err(_) => is_link,
            }
        })
}

/// Add the existing files the redirections of `text` would replace.
pub(super) fn collect_redirect_losses(
    text: &str,
    folders: &[PathBuf],
    losses: &mut Losses,
) -> bool {
    collect(overwritten(text), folders, losses)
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
                        None if next == '\\' => {
                            at += 1;
                            word.extend(characters.get(at));
                        }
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

/// Add the existing files `segment` would delete or overwrite to `losses`.
/// `true` when which files those are cannot be told.
pub(super) fn collect_losses(
    name: &str,
    segment: &CommandSegmentV1,
    folders: &[PathBuf],
    losses: &mut Losses,
) -> bool {
    let arguments: Vec<&str> = segment.arguments.iter().map(String::as_str).collect();
    let lost = match super::outputs::lost(name, &arguments, folders) {
        Some(lost) => lost,
        None => return true,
    };
    if let Some(source) = super::losses::renamed(name, &arguments) {
        // The other name is still a loss when something is there already.
        let changes_more = losses.changes_more;
        losses.moves(folders, source);
        let target = lost.into_iter().skip(1).collect();
        let held = collect(target, folders, losses);
        losses.changes_more = changes_more;
        return held;
    }
    // An archive names its files only inside it.
    losses.changes_more |= matches!(name, "bsdtar" | "cpio" | "tar" | "unzip");
    collect(lost, folders, losses)
}

pub(super) fn collect(lost: Vec<String>, folders: &[PathBuf], losses: &mut Losses) -> bool {
    for operand in lost {
        let operand = unescaped(unquoted(&operand));
        let operand = operand.as_str();
        // The sandbox's own scratch folder and the standard devices hold no work.
        let scratch = ["$TMPDIR/", "${TMPDIR}/", "/dev/"]
            .iter()
            .any(|root| operand.starts_with(root))
            && !operand.split('/').any(|part| part == "..");
        if scratch || matches!(operand, "" | "$TMPDIR" | "${TMPDIR}") {
            continue;
        }
        if operand.contains(['*', '?', '[', '{', '$', '`']) {
            return true;
        }
        losses.changes_more = true;
        for folder in folders {
            if folder.join(operand).symlink_metadata().is_ok() {
                losses.files.push((folder.clone(), operand.to_owned()));
            }
        }
    }
    false
}

/// `word` as the shell names it once its backslashes are gone.
fn unescaped(word: &str) -> String {
    let mut characters = word.chars();
    std::iter::from_fn(|| match characters.next()? {
        '\\' => characters.next(),
        other => Some(other),
    })
    .collect()
}

pub(super) fn unquoted(word: &str) -> &str {
    word.trim_matches(['"', '\''])
}

/// Whether the existing files a command would replace hold work. A file in a
/// private temporary folder outside the workspace holds none. One ignore
/// query is made at most: more than one file, or a query that fails, keeps
/// the review.
pub(super) fn loses_work(losses: Losses, call: &Call<'_>, workspace: &Path) -> bool {
    let mut at_risk = losses.at_risk(workspace);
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
