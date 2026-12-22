//! Names printed by `git ls-files`, `git diff --name-only` and `ls`.
//!
//! `git ls-files 'src/*.ts' | xargs wc -l` hands a reader the paths Git or
//! `ls` printed. Like the search listings beside it, this module recognizes
//! only the shape and admits nothing: the Git read keeps its own proof, the
//! child keeps its own, and a run that cannot be proven still goes through the
//! workspace sandbox.
//!
//! A printed name can reach the child as an option in two ways: it begins with
//! a dash, or `xargs` splits it at a space and a later word does. `rg` has
//! `--pre` and `sed` has `-i`, so both need names that rule out each: a
//! pathspec such as `src/*.ts`, which puts `src/` in front of every name
//! `git ls-files` prints, and `xargs -0`, which never splits a name. The other
//! children have no option that runs or writes anything.

use crate::CommandSegmentV1;

/// Children with an option that runs a program or changes a file.
const OPTION_SENSITIVE_CHILDREN: [&str; 2] = ["rg", "sed"];

/// Whether every name the producer prints begins with a written path.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Names {
    Rooted,
    Bare,
}

/// `git ls-files [OPTIONS] [--] [PATHSPEC...]`, after the subcommand.
fn tracked_names(arguments: &[String]) -> Option<Names> {
    let mut pathspecs = Vec::new();
    let mut options = true;
    for argument in arguments {
        match argument.as_str() {
            "--" if options => options = false,
            "-z" | "-c" | "--cached" | "-m" | "--modified" | "-o" | "--others"
            | "--exclude-standard" | "--deduplicate"
                if options => {}
            option if options && option.starts_with('-') => return None,
            pathspec => pathspecs.push(pathspec),
        }
    }
    let mut included = pathspecs
        .iter()
        .filter(|pathspec| !pathspec.starts_with(":!") && !pathspec.starts_with(":^"))
        .peekable();
    let rooted = included.peek().is_some()
        && included.all(|pathspec| {
            pathspec.starts_with(|first: char| first.is_ascii_alphanumeric() || first == '_')
                // Git resolves `src/../-x` to the name `-x`.
                && !pathspec.split('/').any(|part| part == "..")
        });
    Some(if rooted { Names::Rooted } else { Names::Bare })
}

/// `git diff|show|log --name-only ...`, after the subcommand. `show` and `log`
/// print the commit as well unless the format is empty.
fn changed_names(subcommand: &str, arguments: &[String]) -> Option<Names> {
    let mut names_only = false;
    let mut silent_commit = subcommand == "diff";
    for argument in arguments {
        match argument.as_str() {
            "--" => break,
            "--name-only" => names_only = true,
            "--format=" | "--pretty=" | "--pretty=format:" | "--pretty=tformat:" => {
                silent_commit = true;
            }
            "--cached" | "--staged" | "--merge-base" | "--no-renames" | "--relative"
            | "--no-color" | "--no-ext-diff" | "-M" | "-z" | "-r" => {}
            option if option.starts_with('-') => {
                let count = option.strip_prefix("-n").or(option.strip_prefix('-'));
                let filter = option.strip_prefix("--diff-filter=");
                if !(count.is_some_and(super::bounded_count)
                    || filter.is_some_and(|kinds| {
                        !kinds.is_empty() && kinds.bytes().all(|kind| kind.is_ascii_alphabetic())
                    }))
                {
                    return None;
                }
            }
            _ => {}
        }
    }
    (names_only && silent_commit).then_some(Names::Bare)
}

/// `ls [OPTIONS] [PATH...]` printing names alone: no long format and no walk.
fn listed_names(arguments: &[String]) -> Option<Names> {
    arguments
        .iter()
        .take_while(|argument| *argument != "--")
        .filter(|argument| argument.starts_with('-'))
        .all(|option| {
            option.len() > 1 && option[1..].chars().all(|flag| "1AacdrStUv".contains(flag))
        })
        .then_some(Names::Bare)
}

/// How the names a segment prints begin, when it is one of these producers.
pub(super) fn printed_names(segment: &CommandSegmentV1) -> Option<Names> {
    if !segment.environment_names.is_empty()
        || !segment.wrapper_chain.is_empty()
        || segment.path_overridden
    {
        return None;
    }
    let arguments = super::without_stderr_merge(&segment.arguments);
    match segment.executable.as_deref()? {
        "ls" => listed_names(arguments),
        "git" => {
            let arguments = match arguments {
                [pager, rest @ ..] if pager == "--no-pager" => rest,
                _ => arguments,
            };
            let (subcommand, rest) = arguments.split_first()?;
            match subcommand.as_str() {
                "ls-files" => tracked_names(rest),
                "diff" | "show" | "log" => changed_names(subcommand, rest),
                _ => None,
            }
        }
        _ => None,
    }
}

/// An `xargs` segment fed by one of these producers in the same pipeline.
pub(super) fn xargs_follows(
    previous: &CommandSegmentV1,
    pipeline_index: usize,
    execution_context: &str,
    arguments: &[String],
) -> bool {
    previous.pipeline_index + 1 == pipeline_index
        && previous.execution_context == execution_context
        && printed_names(previous).is_some_and(|names| {
            super::xargs(arguments).is_some_and(|xargs| {
                (names == Names::Rooted && xargs.null_separated)
                    || xargs
                        .child
                        .first()
                        .is_some_and(|child| !OPTION_SENSITIVE_CHILDREN.contains(&child.as_str()))
            })
        })
}

#[cfg(test)]
#[path = "read_only_fanout_names_tests.rs"]
mod tests;
