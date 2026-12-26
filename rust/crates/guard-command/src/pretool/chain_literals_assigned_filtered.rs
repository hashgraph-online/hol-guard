//! Kept output a later substitution filters:
//! `o=$(git status --short); n=$(echo "$o" | grep -c src); echo "$n"`.
//!
//! `echo "$o" | grep -c src` counts lines of what `git status --short`
//! printed, so it is read as `git status --short | grep -c src`. The later
//! value then says where it came from, and every rule that judges a lookup
//! judges this one the same way, whatever slot it fills. A printed stand-in
//! would not do: the later value could be used as a file name, which the
//! stand-in cannot name.
//!
//! Only the start of the substitution is read this way, and only when each
//! program behind it treats its input as data and nothing else in it expands.

use super::super::ShellCommandSubstitution;
use super::scan::{command_begins, expands, listed, one_pipeline, words};

/// Programs that filter their input. None of them runs what it reads or
/// evaluates a bare name.
const FILTERS: &str =
    "awk cat column cut egrep fgrep fmt fold grep head jq nl rev rg sed sort tail tr uniq wc";

/// Spellings that print a quoted value and nothing else.
const PRINTERS: [&str; 5] = [
    "echo",
    "printf '%s\\n'",
    "printf \"%s\\n\"",
    "printf '%s'",
    "printf \"%s\"",
];

/// Where `echo "$name" ` stands ahead of the pipe in `source`, when `source`
/// is that print handed to filters.
pub(super) fn printed_source(
    chars: &[char],
    source: &ShellCommandSubstitution,
    name: &str,
) -> Option<(usize, usize)> {
    let raw: String = chars
        .get(source.body_start..source.body_end)?
        .iter()
        .collect();
    let body = raw.trim_start_matches([' ', '\t']);
    if source.kind != "dollar" || !raw.is_ascii() || body.contains(['\n', '\r']) {
        return None;
    }
    let rest = PRINTERS.iter().find_map(|printer| {
        let value = body.strip_prefix(printer)?.strip_prefix(' ')?;
        let value = value.trim_start_matches(' ');
        value
            .strip_prefix(&format!("\"${name}\""))
            .or_else(|| value.strip_prefix(&format!("\"${{{name}}}\"")))
    })?;
    let filters = rest.trim_start_matches([' ', '\t']).strip_prefix('|')?;
    if expands(filters)
        || filters.contains("<<")
        || !one_pipeline(filters)
        || !only_filters(filters)
    {
        return None;
    }
    let start = source.body_start + (raw.len() - body.len());
    Some((start, source.body_end - filters.len() - 1))
}

/// Whether every stage of the pipeline `text` runs one of [`FILTERS`].
fn only_filters(text: &str) -> bool {
    let chars: Vec<char> = text.chars().collect();
    let begins = command_begins(&chars, &[]);
    let mut starts = vec![0];
    starts.extend(begins.iter().copied().filter(|&begin| begin > 0));
    starts.dedup();
    if text.trim_end().ends_with('|') {
        return false;
    }
    starts.iter().all(|&start| {
        let end = begins
            .iter()
            .rposition(|&begin| begin == start)
            .map_or(start, |at| at + 1);
        words(&chars, &[], start, end)
            .and_then(|words| words.first().map(|program| listed(FILTERS, program)))
            .unwrap_or(false)
    })
}

#[cfg(test)]
#[path = "chain_literals_assigned_filtered_tests.rs"]
mod tests;
