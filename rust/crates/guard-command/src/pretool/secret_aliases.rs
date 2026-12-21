//! Command operands that reach a secret file through a symbolic link.
//!
//! The text screens recognize a secret by how a command spells its path
//! (`cat .env`). A link such as `notes.txt -> .env` reaches the same file
//! under an ordinary name, so each literal operand is also resolved on disk
//! and classified by the file it reaches. Operands already spelled as a secret
//! path stay with those screens; this only adds the reach through a link, so
//! a link never makes a read of a secret look more ordinary than a direct one.
use super::{PathContext, PreToolDecisionV1};
use crate::shell_secret_read_support::{classify_secret_path, hard_linked_secret, sensitive_path};
use crate::{CanonicalCommandV1, CommandSegmentV1};
use std::path::{Path, PathBuf};

/// The most directories a chain of `cd` steps is followed through.
const MAX_DIRECTORIES: usize = 8;

/// Whether any literal operand of `model` resolves, through a symbolic link
/// below the working or home directory, to a secret-classified file.
///
/// A step after `cd DIR` opens its operands from `DIR`, so each literal `cd`
/// target joins the directories every later operand is resolved from. The
/// starting directory stays among them: a `cd` that fails leaves the next
/// step of a `;` list running there.
///
/// Each `cd` can only add the places the earlier ones led to, so the set is
/// kept without repeats and bounded by [`MAX_DIRECTORIES`]. Past the bound the
/// oldest moves are dropped, never the starting directory or the place every
/// `cd` so far reached. An unbounded set doubled with each `cd`, and a chain
/// of forty of them never finished.
pub(crate) fn names_secret_alias(model: &CanonicalCommandV1, context: PathContext<'_>) -> bool {
    operand_reaches(model, context, |operand, cwd, home| {
        classify_secret_path(operand, cwd, home).is_none()
            && sensitive_path(operand, cwd, home).is_some()
    })
}

/// Whether any literal operand of `model`, followed through `cd` steps as
/// [`names_secret_alias`] does, is a hard link to a credential. The exact-safe
/// read proofs judge spellings and symbolic links themselves; a hard link is
/// the one second name they cannot see.
pub(crate) fn names_hard_linked_secret(
    model: &CanonicalCommandV1,
    context: PathContext<'_>,
) -> bool {
    operand_reaches(model, context, |operand, cwd, home| {
        hard_linked_secret(operand, cwd, home).is_some()
    })
}

fn operand_reaches(
    model: &CanonicalCommandV1,
    context: PathContext<'_>,
    reaches: impl Fn(&str, Option<&Path>, Option<&Path>) -> bool,
) -> bool {
    let home = context.home_dir.map(Path::new);
    let mut directories: Vec<Option<PathBuf>> = vec![context.cwd.map(PathBuf::from)];
    for segment in &model.segments {
        let reaches_secret = segment
            .arguments
            .iter()
            .map(String::as_str)
            .filter_map(operand)
            .any(|operand| {
                directories
                    .iter()
                    .any(|directory| reaches(operand, directory.as_deref(), home))
            });
        if reaches_secret {
            return true;
        }
        if let Some(target) = changed_directory(segment, home) {
            let moved: Vec<Option<PathBuf>> = directories
                .iter()
                .map(|directory| match directory {
                    _ if target.is_absolute() => Some(target.clone()),
                    Some(directory) => Some(directory.join(&target)),
                    None => None,
                })
                .collect();
            for directory in moved {
                let directory = directory.map(|path| path.components().collect::<PathBuf>());
                match directories.iter().position(|known| *known == directory) {
                    Some(0) => {}
                    Some(at) => {
                        directories.remove(at);
                        directories.push(directory);
                    }
                    None => directories.push(directory),
                }
            }
            if directories.len() > MAX_DIRECTORIES {
                directories.drain(1..directories.len() - (MAX_DIRECTORIES - 1));
            }
        }
    }
    false
}

/// The directory a plain `cd DIR` or `pushd DIR` names, with a leading `~/`
/// read from the home directory.
fn changed_directory(segment: &CommandSegmentV1, home: Option<&Path>) -> Option<PathBuf> {
    let executable = segment.executable.as_deref()?;
    if !matches!(
        crate::pretool::executable_basename(executable),
        "cd" | "pushd"
    ) {
        return None;
    }
    let [target] = segment.arguments.as_slice() else {
        return None;
    };
    match target.strip_prefix("~/") {
        Some(rest) => home.map(|home| home.join(rest)),
        None if target == "~" => home.map(Path::to_path_buf),
        None => Some(PathBuf::from(target)),
    }
}

/// `names_secret_alias` for a command decision the authority did not prove
/// benign. A proven-benign decision already settled what its operands reach.
pub(super) fn decision_names_secret_alias(
    decision: Option<&Result<PreToolDecisionV1, String>>,
    context: PathContext<'_>,
) -> bool {
    decision
        .and_then(|decision| decision.as_ref().ok())
        .is_some_and(|decision| {
            !decision.explicitly_benign && names_secret_alias(&decision.command_model, context)
        })
}

/// The path a literal argument names: a plain word, or the value of a long
/// `--option=value`. Other options name no file.
pub(super) fn operand(argument: &str) -> Option<&str> {
    let value = match argument.strip_prefix("--") {
        Some(option) => option.split_once('=')?.1,
        None if argument.starts_with('-') => return None,
        None => argument,
    };
    (!value.is_empty() && !value.contains('\0')).then_some(value)
}

#[cfg(test)]
#[path = "secret_aliases_tests.rs"]
mod tests;
