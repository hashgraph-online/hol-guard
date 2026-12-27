//! Paths outside the workspace (D1, D7) and existing work inside it that a
//! command would delete or overwrite (D5).

use super::super::Call;
use super::losses::Losses;
use crate::pretool::PathContext;
use crate::{CanonicalCommandV1, CommandSegmentV1};
use guard_contracts::GuardExecutionEnvironmentV1;
use std::path::{Path, PathBuf};

/// Where the parts of a command run, and what the box is given beside the
/// workspace.
#[derive(Clone, Copy)]
pub(super) struct Place<'a> {
    pub(super) workspace: &'a Path,
    /// Those a segment may run in.
    pub(super) folders: &'a [PathBuf],
    /// How far the first of them sits below the workspace.
    pub(super) depth: usize,
    /// The one other folder the box is given to read.
    pub(super) scratch: Option<&'a Path>,
    /// Which segments run only once the command has moved into `scratch`.
    pub(super) joined: &'a [bool],
}

impl<'a> Place<'a> {
    fn scratch_for(&self, segment: usize) -> Option<&'a Path> {
        let joined = self.joined.get(segment).copied().unwrap_or(false);
        self.scratch.filter(|_| joined)
    }

    /// Whether every part from the move on is joined to it.
    pub(super) fn all_joined(&self) -> bool {
        let mut after = self.joined.iter().skip_while(|joined| !**joined);
        after.next().is_some() && after.all(|joined| *joined)
    }

    fn scratch_for_all(&self) -> Option<&'a Path> {
        self.scratch.filter(|_| self.all_joined())
    }
}

/// Whether a segment names something outside the workspace that the ordinary
/// read rules do not already allow.
pub(super) fn reaches_outside(model: &CanonicalCommandV1, place: &Place<'_>) -> bool {
    use super::super::super::{cwd, reach};
    let read = |segment: &CommandSegmentV1, scratch: Option<&Path>| -> Vec<(String, PathBuf)> {
        let Some(scratch) = scratch else {
            return super::lent_operands::of(segment);
        };
        let words = segment.arguments.iter();
        words
            .filter_map(|word| {
                let path = Path::new(word);
                let real = path.is_absolute().then(|| path.canonicalize().ok())??;
                real.starts_with(scratch).then(|| (word.clone(), real))
            })
            .collect()
    };
    let fixed = crate::pretool::workspace_contained::fixed::Fixed::of(&model.normalized_text);
    let below = cwd::depths(model, place.workspace);
    let targets = overwritten(&model.normalized_text);
    model.segments.iter().enumerate().any(|(index, segment)| {
        let scratch = place.scratch_for(index);
        // A word spelled `$'…'` holds no name only the shell knows.
        let spelled = super::quotes::plainly(&segment.text).map(|text| CommandSegmentV1 {
            text,
            ..segment.clone()
        });
        let segment = spelled.as_ref().unwrap_or(segment);
        spread(&segment.text).any(|name| output_leaves(&name, place))
            || any_link_leaves(segment.arguments.iter(), place, scratch)
            || segment.executable.is_some()
                && reach::reaches_outside(
                    segment,
                    &super::program_name(segment),
                    place.workspace,
                    &reach::Settled {
                        fixed,
                        granted: &[],
                        granted_reads: &read(segment, scratch),
                    },
                    below.get(index).copied().unwrap_or(0) + place.depth,
                )
    }) || any_link_leaves(targets.iter(), place, place.scratch_for_all())
        || climbs_out(model)
}

/// The same for the files a command writes that its model does not name.
pub(super) fn written_outside(targets: &[String], place: &Place<'_>) -> bool {
    targets.iter().any(|word| climbs(word))
        || any_link_leaves(targets.iter(), place, place.scratch_for_all())
}

/// Whether a file a program is told to write is not in the workspace. It may
/// be spelled inside an option or a script, where no path is looked for.
fn output_leaves(output: &str, place: &Place<'_>) -> bool {
    let word = unescaped(unquoted(output));
    let temporary = ["$TMPDIR", "${TMPDIR}"]
        .iter()
        .any(|root| word.starts_with(root));
    climbs(&word)
        || !temporary
            && (super::super::super::reach::outside_from(&word, "", place.workspace, place.depth)
                || any_link_leaves(std::iter::once(&word), place, None))
}

/// The names a `{one,two}` outside quotes in `text` stands for, each with what
/// comes ahead of the brace.
fn spread(text: &str) -> impl Iterator<Item = String> + '_ {
    let words = text.split_whitespace().filter_map(|word| {
        let (ahead, inside) = word.split_once('{')?;
        let plain = !word.contains(['\'', '"', '$', '`', '\\']) && inside.contains(',');
        plain.then_some((ahead, inside))
    });
    words.flat_map(|(ahead, inside)| {
        let names = inside.split(['{', ',', '}']);
        names.map(move |name| format!("{ahead}{name}"))
    })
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

/// Whether a name, read from a folder a segment may run in, is a link that
/// resolves outside the workspace. A full path inside it is read from there.
fn any_link_leaves<'a>(
    words: impl Iterator<Item = &'a String>,
    place: &Place<'_>,
    scratch: Option<&Path>,
) -> bool {
    let Ok(root) = place.workspace.canonicalize() else {
        return true;
    };
    let workspace = place.workspace;
    words
        // `--file=link` and `of=link` name what stands behind the sign.
        .flat_map(|word| {
            [
                Some(word.as_str()),
                word.split_once('=').map(|(_, value)| value),
            ]
        })
        .flatten()
        .map(unquoted)
        .filter(|word| !word.is_empty() && !word.starts_with(['-', '~']))
        .any(|word| {
            if word.starts_with('/') {
                let path = Path::new(word);
                let inside = path.strip_prefix(workspace).or(path.strip_prefix(&root));
                return inside
                    .ok()
                    .and_then(Path::to_str)
                    .is_some_and(|inside| link_leaves(workspace, inside, &root, scratch));
            }
            place
                .folders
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
pub(super) fn overwritten(text: &str) -> Vec<String> {
    let characters: Vec<char> = text.chars().collect();
    let (mut single, mut double, mut at) = (false, false, 0);
    // A substitution is a command of its own, also inside double quotes: what
    // it goes back to when it ends, and how many brackets are open in it.
    let mut outer: Vec<(bool, Option<usize>)> = Vec::new();
    let mut targets = Vec::new();
    while let Some(&current) = characters.get(at) {
        at += 1;
        match current {
            '\\' if !single => at += 1,
            '\'' if !double => single = !single,
            '"' if !single => double = !double,
            '$' if !single && characters.get(at) == Some(&'(') => {
                at += 1;
                outer.push((std::mem::take(&mut double), Some(0)));
            }
            '`' if !single => match outer.last() {
                Some((before, None)) => {
                    double = *before;
                    outer.pop();
                }
                _ => outer.push((std::mem::take(&mut double), None)),
            },
            '(' | ')' if !single && !double => {
                let Some((before, Some(open))) = outer.last_mut() else {
                    continue;
                };
                if current == '(' {
                    *open += 1;
                } else if *open > 0 {
                    *open -= 1;
                } else {
                    double = *before;
                    outer.pop();
                }
            }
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
                        None if next.is_whitespace() || ";|&<>()`".contains(next) => break,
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
/// `true` when which files those are cannot be told, or one is outside.
pub(super) fn collect_losses(
    name: &str,
    segment: &CommandSegmentV1,
    place: &Place<'_>,
    losses: &mut Losses,
) -> bool {
    let folders = place.folders;
    let arguments: Vec<&str> = segment.arguments.iter().map(String::as_str).collect();
    let lost = match super::outputs::lost(name, &arguments, folders) {
        Some(lost) => lost,
        None => return true,
    };
    if lost.iter().any(|output| output_leaves(output, place)) {
        return true;
    }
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
    losses.changes_more |= super::archives::archives(name);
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
/// private temporary folder outside the workspace holds none, unless it has a
/// second name. One ignore query is made at most: more than one file, one
/// reached through a link, or a query that fails, keeps the review.
pub(super) fn loses_work(losses: Losses, call: &Call<'_>, workspace: &Path) -> bool {
    let mut at_risk = losses.at_risk(workspace);
    if at_risk
        .iter()
        .any(|(folder, operand)| super::losses::has_another_name(&folder.join(operand)))
    {
        return true;
    }
    // The sandbox on Windows does not write to those folders.
    at_risk.retain(|(folder, operand)| {
        cfg!(windows) || !private_scratch(&folder.join(operand), call, workspace)
    });
    at_risk.sort();
    at_risk.dedup();
    match at_risk.as_slice() {
        [] => false,
        [(folder, operand)] => !git_ignores(
            folder,
            operand,
            workspace,
            call.context,
            call.execution_environment,
        ),
        _ => true,
    }
}

/// Whether Git ignores the one existing file `operand` names in `folder`, by
/// the very name it is stored under.
fn git_ignores(
    folder: &Path,
    operand: &str,
    workspace: &Path,
    context: PathContext<'_>,
    execution_environment: Option<&GuardExecutionEnvironmentV1>,
) -> bool {
    let path = folder.join(operand);
    let context = PathContext {
        cwd: folder.to_str(),
        ..context
    };
    context.cwd.is_some()
        && !super::losses::through_a_link(&path, workspace)
        && super::losses::in_the_same_checkout(&path, folder)
        && (!cfg!(windows) || super::losses::spelled_as_stored(&path, workspace))
        && super::super::super::removal::ignored(context, execution_environment, operand)
}

/// Whether saving to the existing file `operand` names in `workspace` loses
/// nothing: it has no second name and Git ignores it.
pub(in crate::pretool) fn may_be_written_over(
    workspace: &Path,
    operand: &str,
    context: PathContext<'_>,
    execution_environment: Option<&GuardExecutionEnvironmentV1>,
) -> bool {
    !super::losses::has_another_name(&workspace.join(operand))
        && git_ignores(
            workspace,
            operand,
            workspace,
            context,
            execution_environment,
        )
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
