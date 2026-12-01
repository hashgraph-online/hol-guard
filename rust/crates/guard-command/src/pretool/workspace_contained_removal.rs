//! File removal and in-place edits inside the workspace sandbox.
//!
//! The destructive-shell rule matches every `rm`, `dd`, `truncate` and in-place
//! edit, and marks each match uncertain because the rule alone cannot prove a
//! target is safe to lose. A plain `rm` or `rmdir` in the workspace is ordinary
//! cleanup, `truncate` empties or resizes a file the same way `> file` does,
//! and `sed -i` or `perl -i` is the same file edit an agent's own edit tool
//! makes, whether it names its files or `find -exec` hands them over: the
//! sandbox keeps all of them off the network, credentials, the home directory
//! and `.git`, so this module accepts that uncertainty for those programs
//! only. command_shape screens sed scripts so shell execution cannot
//! hide behind containment; perl's runs in the sandbox like any perl. A
//! recursive removal could take uncommitted work, so its targets must be missing
//! or Git-ignored, and it must run before any other command, perl included.
use super::super::git_session_probe::Probe;
use super::PathContext;
use crate::CanonicalCommandV1;
use guard_contracts::{
    GuardExecutionEnvironmentV1, NativeCommandObservationV1, NativeCommandObservationsV1,
    PreToolResultV1,
};
use std::path::Path;

#[path = "workspace_contained_edit_scripts.rs"]
mod edit_scripts;

pub(super) const SHELL_DESTRUCTION: &str = "command.shell-mutations.destructive-shell";

fn segment_indexes(observation: &NativeCommandObservationV1) -> impl Iterator<Item = usize> + '_ {
    observation
        .matcher_evidence
        .iter()
        .map(|evidence| evidence.segment_index)
        .chain(observation.effective_segment_indexes.iter().copied())
}

/// The operands of a plain `rm`, `rmdir` or `truncate` segment and whether it
/// recurses, no operands for an in-place `sed` or `perl` edit, or `None` for
/// any other program, option or shell expansion.
fn removal(model: &CanonicalCommandV1, index: usize) -> Option<(bool, Vec<&str>)> {
    let segment = model.segments.get(index)?;
    let program = segment.executable.as_deref()?;
    if !matches!(
        program,
        "rm" | "rmdir" | "sed" | "perl" | "truncate" | "find"
    ) || segment.path_overridden
        || !segment.wrapper_chain.is_empty()
        || !segment.environment_names.is_empty()
    {
        return None;
    }
    if program == "sed" {
        return in_place_edit(&segment.arguments).then(|| (false, Vec::new()));
    }
    // `find ... -type f -exec sed -i ... {} +` makes the same edit over each
    // file the walk found; the reach check holds the walk to the workspace.
    if program == "find" {
        return crate::find_exec_sed(&segment.arguments)
            .is_some_and(|edit| in_place_edit(&edit[1..]))
            .then(|| (false, Vec::new()));
    }
    // Perl runs its script in the sandbox whatever the switches; the reach
    // check still holds every operand to the workspace.
    if program == "perl" {
        return (super::super::inplace_edit_reason::inplace_editor(segment) == Some("perl"))
            .then(|| (false, Vec::new()));
    }
    if program == "truncate" {
        return truncate_targets(&segment.arguments).map(|operands| (false, operands));
    }
    let (mut recursive, mut options, mut operands) = (false, true, Vec::new());
    for argument in &segment.arguments {
        if options && argument == "--" {
            options = false;
        } else if options && argument.starts_with("--") {
            match argument.as_str() {
                "--recursive" => recursive = true,
                "--force" | "--verbose" | "--dir" => {}
                _ => return None,
            }
        } else if options && argument.len() > 1 && argument.starts_with('-') {
            for flag in argument[1..].chars() {
                match flag {
                    'r' | 'R' => recursive = true,
                    'f' | 'i' | 'I' | 'v' | 'd' => {}
                    _ => return None,
                }
            }
        } else if argument.is_empty() || argument.contains(['$', '`', '~']) {
            return None;
        } else {
            operands.push(argument.as_str());
        }
    }
    (program == "rm" || !recursive).then_some((recursive, operands))
}

/// The file operands of a `truncate` segment, or `None` for an option neither
/// GNU nor BSD documents, or a word the shell would expand. Truncating a file
/// is the write `> file` performs, so the targets are held to the bounds a
/// plain removal is, and the reach check refuses one outside the workspace.
///
/// A pattern is refused rather than read for its literal spelling: the shell
/// picks the files, and `.*/*` names nothing outside the workspace while
/// selecting what is inside `.git`.
fn truncate_targets(arguments: &[String]) -> Option<Vec<&str>> {
    let (mut options, mut operands) = (true, Vec::new());
    let mut words = arguments.iter();
    while let Some(argument) = words.next() {
        let argument = argument.as_str();
        if options && argument == "--" {
            options = false;
        } else if options && argument.starts_with("--") {
            let long = &argument[2..];
            let (name, value) = long
                .split_once('=')
                .map_or((long, None), |(name, value)| (name, Some(value)));
            match name {
                "no-create" | "io-blocks" if value.is_none() => {}
                // The size, or the file whose size to copy.
                "size" | "reference" => {
                    if value.is_none() && words.next().is_none() {
                        return None;
                    }
                }
                _ => return None,
            }
        } else if options && argument.len() > 1 && argument.starts_with('-') {
            let flags = &argument[1..];
            for (position, flag) in flags.char_indices() {
                match flag {
                    'c' | 'o' => {}
                    // The rest of the word, or the next word, is the value. A
                    // size is a count, so it is read either way; a reference is
                    // a path, and the reach check reads a separate word but
                    // skips anything still attached to its option, so the
                    // attached spelling would carry a file past it unseen.
                    's' => {
                        if position + 1 == flags.len() && words.next().is_none() {
                            return None;
                        }
                        break;
                    }
                    'r' => {
                        if position + 1 != flags.len() || words.next().is_none() {
                            return None;
                        }
                        break;
                    }
                    _ => return None,
                }
            }
        } else if argument.is_empty() || argument.contains(['$', '`', '~', '*', '?', '[', '{']) {
            return None;
        } else {
            operands.push(argument);
        }
    }
    (!operands.is_empty()).then_some(operands)
}

/// Whether `sed` runs with `-i` (GNU or BSD spelling) and only the options
/// both document. The script and file operands are left as they are.
fn in_place_edit(arguments: &[String]) -> bool {
    let mut in_place = false;
    let mut words = arguments.iter();
    while let Some(argument) = words.next() {
        let argument = argument.as_str();
        if argument == "--" {
            break;
        }
        if let Some(long) = argument.strip_prefix("--") {
            let (name, value) = long
                .split_once('=')
                .map_or((long, None), |(name, value)| (name, Some(value)));
            match name {
                "in-place" => in_place = true,
                "expression" | "file" | "line-length" => {
                    if value.is_none() && words.next().is_none() {
                        return false;
                    }
                }
                "regexp-extended" | "quiet" | "silent" | "separate" | "null-data" | "posix"
                | "sandbox" | "unbuffered" | "debug" | "zero-terminated"
                    if value.is_none() => {}
                _ => return false,
            }
            continue;
        }
        let Some(flags) = argument.strip_prefix('-').filter(|flags| !flags.is_empty()) else {
            continue;
        };
        for (position, flag) in flags.char_indices() {
            match flag {
                // The rest of the word is a backup suffix.
                'i' => {
                    in_place = true;
                    break;
                }
                // The rest of the word, or the next word, is the value.
                'e' | 'f' | 'l' => {
                    if position + 1 == flags.len() && words.next().is_none() {
                        return false;
                    }
                    break;
                }
                'E' | 'r' | 'n' | 's' | 'u' | 'z' => {}
                _ => return false,
            }
        }
    }
    in_place
}

/// Whether `observation` is the destructive-shell match on plain removals and
/// in-place edits.
pub(super) fn accepted(
    observation: &NativeCommandObservationV1,
    model: &CanonicalCommandV1,
) -> bool {
    let mut indexes = segment_indexes(observation).peekable();
    observation.rule_id == SHELL_DESTRUCTION
        && observation.uncertainty_reasons == ["matcher-failure"]
        && indexes.peek().is_some()
        && indexes.all(|index| removal(model, index).is_some())
}

/// The uncertainty the binding may carry: one per accepted removal match.
pub(super) fn accepted_uncertainty(
    extensions: &NativeCommandObservationsV1,
    model: &CanonicalCommandV1,
) -> usize {
    extensions
        .observations
        .iter()
        .filter(|observation| {
            !observation.uncertainty_reasons.is_empty() && accepted(observation, model)
        })
        .count()
}

/// Whether a recursive removal could take work Git does not already ignore.
pub(super) fn loses_work(
    result: &PreToolResultV1,
    model: &CanonicalCommandV1,
    context: PathContext<'_>,
    execution_environment: Option<&GuardExecutionEnvironmentV1>,
) -> bool {
    let (Some(extensions), Some(cwd)) = (result.command_extensions.as_ref(), context.cwd) else {
        return true;
    };
    let cwd = Path::new(cwd);
    let removals: Vec<(usize, Vec<&str>)> = extensions
        .observations
        .iter()
        .filter(|observation| observation.rule_id == SHELL_DESTRUCTION)
        .flat_map(segment_indexes)
        .filter_map(|index| match removal(model, index) {
            Some((true, operands)) => Some((index, operands)),
            _ => None,
        })
        .collect();
    if removals.is_empty() {
        return false;
    }
    // An earlier command could create or move what the removal names. A plain
    // `cd` only changes where the removal runs, which the walk below follows.
    let first_other = model
        .segments
        .iter()
        .enumerate()
        .position(|(index, segment)| {
            !enters_directory(segment)
                && (removal(model, index).is_none()
                    || segment.executable.as_deref() == Some("perl"))
        })
        .unwrap_or(model.segments.len());
    if removals.iter().any(|(index, _)| *index > first_other) {
        return true;
    }
    // Every directory each removal can run in (`cd app;` may also fail and
    // stay put). A move the walk cannot follow keeps the review.
    let (Some(locations), Ok(root)) = (super::cwd::locations(model, cwd), cwd.canonicalize())
    else {
        return true;
    };
    let mut ignore = IgnoreProbe::new(context, execution_environment);
    removals.iter().any(|(index, operands)| {
        let Some(directories) = locations.get(*index).filter(|found| !found.is_empty()) else {
            return true;
        };
        directories.iter().any(|directory| {
            operands.iter().any(|operand| {
                if operand.contains(['*', '?', '[', '{']) {
                    return true;
                }
                let path = directory.join(operand);
                if std::fs::symlink_metadata(&path).is_err() {
                    return false;
                }
                resolved(&path)
                    .as_deref()
                    .and_then(|path| path.strip_prefix(&root).ok())
                    .and_then(Path::to_str)
                    .filter(|relative| !relative.is_empty())
                    .is_none_or(|relative| !ignore.ignores(relative))
            })
        })
    })
}

/// Where the entry really sits, so a `cd` through a link, a `..` step, or a
/// `link/` that `rm -r` follows cannot pass a tracked tree off as ignored.
fn resolved(path: &Path) -> Option<std::path::PathBuf> {
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        return std::fs::canonicalize(path).ok();
    };
    let entry = std::fs::canonicalize(parent).ok()?.join(name);
    let end = path.as_os_str().as_encoded_bytes();
    (!(end.ends_with(b"/") || end.ends_with(b"/.")) || !entry.is_symlink()).then_some(entry)
}

/// A bare `cd` to one literal directory; a `CDPATH`, wrapper or assignment
/// could send it elsewhere.
fn enters_directory(segment: &crate::CommandSegmentV1) -> bool {
    segment.executable.as_deref() == Some("cd")
        && segment.arguments.len() == 1
        && segment.wrapper_chain.is_empty()
        && segment.environment_names.is_empty()
        && !segment.path_overridden
        && !segment.text.to_ascii_lowercase().contains("cdpath")
}

/// Whether a local `rsync` copy could replace a destination Git does not
/// ignore. Overwriting uncommitted files loses work the sandbox cannot
/// restore, the same loss a recursive removal is held to.
pub(super) fn rsync_replaces_work(
    model: &CanonicalCommandV1,
    command_text: Option<&str>,
    context: PathContext<'_>,
    execution_environment: Option<&GuardExecutionEnvironmentV1>,
) -> bool {
    let mut ignore = IgnoreProbe::new(context, execution_environment);
    super::super::rsync_local::replaces_work(
        &model.segments,
        Some(command_text.unwrap_or(&model.normalized_text)),
        context.cwd.map(Path::new),
        &mut |operand| ignore.ignores(operand),
    )
}

/// Git's answer to whether a path is ignored. The repository is asked only
/// when a path exists, and only after its configuration proves inert.
struct IgnoreProbe<'a> {
    context: PathContext<'a>,
    execution_environment: Option<&'a GuardExecutionEnvironmentV1>,
    probe: Option<Option<Probe>>,
}

impl<'a> IgnoreProbe<'a> {
    fn new(
        context: PathContext<'a>,
        execution_environment: Option<&'a GuardExecutionEnvironmentV1>,
    ) -> Self {
        Self {
            context,
            execution_environment,
            probe: None,
        }
    }

    fn ignores(&mut self, operand: &str) -> bool {
        let (context, environment) = (self.context, self.execution_environment);
        self.probe
            .get_or_insert_with(|| {
                let probe = Probe::new("git", &[], context, None, environment)?;
                let (effective, repository) = probe.config()?;
                super::super::git_local_writes::inert(&effective, &repository).then_some(probe)
            })
            .as_ref()
            .and_then(|probe| probe.text(&["check-ignore", "--", operand]))
            .is_some()
    }
}

/// Whether a destructive argument names the whole workspace, an ancestor of
/// it, or every entry at its root. Deleting build output stays contained;
/// wiping the workspace loses uncommitted work like `git reset --hard`.
///
/// `below` is how many directories under the workspace root the segment's
/// shell stands, so a relative operand is resolved from there: after
/// `cd build`, `rm -f ../*` names every entry at the root, not at its parent.
fn broad_target(argument: &str, workspace: &Path, below: usize) -> bool {
    use std::path::Component;
    // BSD `sed -i ''` passes an empty backup suffix, not a path.
    if argument.is_empty() || argument.starts_with('-') {
        return false;
    }
    if argument.starts_with('~') || argument.contains('$') {
        return true;
    }
    let path = Path::new(argument);
    let joined = if path.is_absolute() {
        path.to_path_buf()
    } else {
        // The names of the directories the shell descended through do not
        // matter: a `..` pops whatever stands above it, so a placeholder per
        // level resolves the operand at the right depth.
        let mut base = workspace.to_path_buf();
        for _ in 0..below {
            base.push("_");
        }
        base.join(path)
    };
    let mut normal = std::path::PathBuf::new();
    for component in joined.components() {
        match component {
            Component::ParentDir => {
                normal.pop();
            }
            Component::CurDir => {}
            other => normal.push(other),
        }
    }
    let root_glob = normal
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| {
            // Brackets and braces can spell any name, so only a literal
            // stem or suffix such as `*.pyc` keeps a root glob narrow.
            name.chars().all(|c| matches!(c, '*' | '.' | '?')) || name.contains(['[', '{', '\\'])
        });
    // The volume may be case-insensitive, so `/Users/me/Proj` can name the
    // workspace `/Users/me/proj`.
    let fold = |path: &Path| std::path::PathBuf::from(path.to_string_lossy().to_ascii_lowercase());
    let (normal, workspace) = (fold(&normal), fold(workspace));
    workspace.starts_with(&normal) || (root_glob && normal.parent() == Some(workspace.as_path()))
}

/// The files a `find ... -exec sed -i ... {} +` edits, spelled as the glob
/// that names them: each root joined with the walk's first name test, or the
/// bare root when it has none. `find . -name '*.py' -exec sed -i` then reads
/// as `sed -i ./*.py`, an edit the wipe screen lets through, and `find .
/// -type f -exec sed -i` as an edit of the whole root, which it does not.
fn found_targets(segment: &crate::CommandSegmentV1) -> Option<Vec<String>> {
    if segment.executable.as_deref() != Some("find") {
        return None;
    }
    crate::find_exec_sed(&segment.arguments)?;
    let at = segment.arguments.iter().position(|word| word == "-exec")?;
    let shape = crate::read_only_fanout::find_shape(&segment.arguments[..at])?;
    Some(
        shape
            .roots
            .iter()
            .map(|root| match shape.patterns.first() {
                Some(pattern) => format!("{}/{pattern}", root.trim_end_matches('/')),
                None => root.clone(),
            })
            .collect(),
    )
}

pub(super) fn destroys_workspace(
    result: &PreToolResultV1,
    model: &CanonicalCommandV1,
    workspace: &Path,
) -> bool {
    let Some(extensions) = result.command_extensions.as_ref() else {
        return true;
    };
    let below = super::cwd::depths(model, workspace);
    extensions
        .observations
        .iter()
        .filter(|observation| observation.rule_id == SHELL_DESTRUCTION)
        .flat_map(segment_indexes)
        .any(|index| {
            model.segments.get(index).is_none_or(|segment| {
                let below = below.get(index).copied().unwrap_or(0);
                if let Some(targets) = found_targets(segment) {
                    return targets
                        .iter()
                        .any(|target| broad_target(target, workspace, below));
                }
                let scripts = edit_scripts::edit_scripts(segment);
                segment
                    .arguments
                    .iter()
                    .enumerate()
                    .filter(|(position, _)| !scripts.contains(position))
                    .any(|(_, argument)| broad_target(argument, workspace, below))
            })
        })
}

#[cfg(test)]
#[path = "workspace_contained_removal_tests.rs"]
mod tests;
