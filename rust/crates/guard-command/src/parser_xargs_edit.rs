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
//! from a rooted listing search of the same pipeline (`rg -l --null PATTERN
//! ROOT`, `grep -rlZ PATTERN ROOT`) read with `xargs -0`, every `xargs` option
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
/// `pipeline_index` directly, and both sides separate names with NUL, so
/// every name the edit receives is one operand carrying a root as prefix.
///
/// Without NUL on both sides `xargs` splits names at blanks and quotes, and
/// a listed file named `src/a -e 'e touch x'` would hand `sed` a script no
/// screen ever read.
pub(crate) fn fed_by_listing(
    previous: &CommandSegmentV1,
    pipeline_index: usize,
    execution_context: &str,
    xargs_arguments: &[String],
) -> bool {
    previous.pipeline_index + 1 == pipeline_index
        && previous.execution_context == execution_context
        && crate::read_only_fanout::listing::producer(previous)
        && listing_shape(previous).is_some_and(|shape| shape.null_separated)
        && reads_null_separated(xargs_arguments)
}

fn listing_shape(
    segment: &CommandSegmentV1,
) -> Option<crate::read_only_fanout::listing::ListingShape<'_>> {
    let tool = executable_basename(segment.executable.as_deref()?);
    crate::read_only_fanout::listing::shape(tool, &segment.arguments)
}

/// Whether the `xargs` options written before its `sed` include `-0`.
fn reads_null_separated(arguments: &[String]) -> bool {
    let Some(child) = xargs_sed_edit(Some("xargs"), arguments) else {
        return false;
    };
    arguments[..arguments.len() - child.len()]
        .iter()
        .any(|word| matches!(word.as_str(), "-0" | "--null"))
}

/// Every path the `xargs sed` at `index` can reach: each root of the
/// listing search feeding it joined with each name filter, or the root
/// alone when no filter bounds it (none written, or one that only excludes),
/// or `None` when that segment is not such an edit.
pub(crate) fn edit_targets(segments: &[CommandSegmentV1], index: usize) -> Option<Vec<String>> {
    let segment = segments.get(index)?;
    xargs_sed_edit(segment.executable.as_deref(), &segment.arguments)?;
    let previous = segments.get(index.checked_sub(1)?)?;
    if !fed_by_listing(
        previous,
        segment.pipeline_index,
        &segment.execution_context,
        &segment.arguments,
    ) {
        return None;
    }
    let shape = listing_shape(previous)?;
    let unbounded =
        shape.patterns.is_empty() || shape.patterns.iter().any(|glob| glob.starts_with('!'));
    let mut targets = Vec::new();
    for root in &shape.roots {
        if unbounded {
            targets.push((*root).to_owned());
            continue;
        }
        let root = root.trim_end_matches('/');
        targets.extend(shape.patterns.iter().map(|glob| format!("{root}/{glob}")));
    }
    Some(targets)
}

#[cfg(test)]
#[path = "parser_xargs_edit_tests.rs"]
mod tests;
