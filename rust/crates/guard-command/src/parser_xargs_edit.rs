//! `xargs sed`: one in-place edit over the files another command lists.
//!
//! Agents apply a rename across a tree as `rg -l old tests | xargs sed -i
//! 's/old/new/g'` as often as with `find ... -exec sed -i ... {} +`. `xargs`
//! is a nested command executor, so the parser refused the segment as
//! unmodelled and the rename became a review the agent could only wait on,
//! while the `find` spelling of the same edit already runs in the workspace
//! sandbox.
//!
//! This shape is parsed instead of refused only when the names come straight
//! from a rooted listing search of the same pipeline (`rg -l PATTERN ROOT`,
//! `grep -rl PATTERN ROOT`), every `xargs` option
//! changes how the names are batched or split, and the program it runs is
//! `sed` given options and literal scripts and nothing else: the files come
//! from the input alone, exactly as `find` hands `{}` to its `sed`. Workspace
//! containment still screens the script for execution, and the sandbox, not
//! this parser, bounds which files the edit can write.
//!
//! A replacement string (`-I`), an argument file (`-a`), a prompt (`-p`), a
//! delimiter (`-d`), or a `sed` word that could add a file operand keeps the
//! refusal.

use crate::{executable_basename, CommandSegmentV1};

/// `xargs` options that take no value and only shape how input is split or
/// reported.
const XARGS_FLAGS: &[&str] = &["-r", "--no-run-if-empty", "-0", "--null", "-t", "--verbose"];

/// `xargs` options whose value is a count, written apart or attached.
const XARGS_COUNT_OPTIONS: &[&str] = &["-n", "-P"];

/// The `sed` words, program name first, when `arguments` of an `xargs`
/// segment run only `sed` with options and scripts over the names it reads.
pub(crate) fn xargs_sed_edit<'a>(
    executable: Option<&str>,
    arguments: &'a [String],
) -> Option<&'a [String]> {
    if executable.is_none_or(|value| executable_basename(value) != "xargs") {
        return None;
    }
    let mut index = 0;
    while let Some(word) = arguments.get(index) {
        let word = word.as_str();
        if XARGS_FLAGS.contains(&word) {
            index += 1;
            continue;
        }
        let Some(option) = XARGS_COUNT_OPTIONS
            .iter()
            .find(|option| word.starts_with(**option))
        else {
            break;
        };
        let attached = &word[option.len()..];
        let value = if attached.is_empty() {
            index += 1;
            arguments.get(index)?.as_str()
        } else {
            attached
        };
        if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        index += 1;
    }
    let child = arguments.get(index..)?;
    let name = child.first()?;
    (matches!(name.as_str(), "sed" | "gsed")
        && !child
            .iter()
            .any(|argument| argument.contains("{}") || matches!(argument.as_str(), ";" | "+"))
        && crate::parser_executables::sed_exec_only_found_files(child))
    .then_some(child)
}

/// Whether `previous` is a rooted listing search feeding the `xargs` at
/// `pipeline_index` directly, so every name the edit receives carries one
/// of its roots as a prefix.
pub(crate) fn fed_by_listing(
    previous: &CommandSegmentV1,
    pipeline_index: usize,
    execution_context: &str,
) -> bool {
    previous.pipeline_index + 1 == pipeline_index
        && previous.execution_context == execution_context
        && crate::read_only_fanout::listing::producer(previous)
}

/// The roots and the first name glob of the listing search feeding the
/// `xargs sed` at `index`, as the paths the edit can reach, or `None` when
/// that segment is not such an edit.
pub(crate) fn edit_targets(segments: &[CommandSegmentV1], index: usize) -> Option<Vec<String>> {
    let segment = segments.get(index)?;
    xargs_sed_edit(segment.executable.as_deref(), &segment.arguments)?;
    let previous = segments.get(index.checked_sub(1)?)?;
    if !fed_by_listing(previous, segment.pipeline_index, &segment.execution_context) {
        return None;
    }
    let tool = executable_basename(previous.executable.as_deref()?);
    let shape = crate::read_only_fanout::listing::shape(tool, &previous.arguments)?;
    let name = shape.patterns.first().copied();
    Some(
        shape
            .roots
            .iter()
            .map(|root| match name {
                Some(name) => format!("{}/{name}", root.trim_end_matches('/')),
                None => (*root).to_owned(),
            })
            .collect(),
    )
}

#[cfg(test)]
#[path = "parser_xargs_edit_tests.rs"]
mod tests;
