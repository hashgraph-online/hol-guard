//! Text rewrites behind the redirect projection: dropping an output
//! redirect or a quoted heredoc from the command text, and comparing
//! commands that differ only in descriptor spacing.

use super::*;

/// `2>&1` and `2>/dev/null` glued to `;`, `|`, or `&` name the same command
/// as the form with a space. Other redirects stay in the comparison, so
/// removing `> out` beside a kept copy still counts as a change.
pub(in crate::pretool) fn same_command_aside_from_descriptor_spacing(
    raw: &str,
    command: &str,
) -> bool {
    spaced_descriptor_copies(raw)
        .split_whitespace()
        .eq(spaced_descriptor_copies(command).split_whitespace())
}

pub(in crate::pretool) fn spaced_descriptor_copies(text: &str) -> String {
    const COPIES: &[&str] = &["2>&1", "2>/dev/null"];
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len() + 4);
    let mut index = 0usize;
    while index < chars.len() {
        if matches!(chars[index], ';' | '|' | '&') {
            if let Some(copy) = COPIES.iter().copied().find(|copy| {
                chars[index + 1..]
                    .iter()
                    .copied()
                    .take(copy.chars().count())
                    .eq(copy.chars())
            }) {
                out.push(chars[index]);
                out.push(' ');
                out.push_str(copy);
                index += 1 + copy.chars().count();
                continue;
            }
        }
        out.push(chars[index]);
        index += 1;
    }
    out
}

pub(in crate::pretool) fn remove_output_redirect(
    chars: &[char],
    start: usize,
    out: &mut String,
    context: crate::pretool::PathContext<'_>,
    targets: &mut Vec<String>,
    bounded_writes: &mut bool,
    temporary_writes: &mut bool,
) -> Option<usize> {
    let mut index = start + 1;
    let descriptor = trailing_word(out).to_owned();
    let duplicate = chars.get(index) == Some(&'&');
    match descriptor.as_str() {
        "" => {}
        "1" | "2" | "&" => {
            out.truncate(out.len() - 1);
        }
        _ if descriptor.chars().all(|value| value.is_ascii_digit()) => return None,
        _ => {}
    }
    if duplicate {
        // `2>&1`, `>&2` and `1>&2` open no file. Each is kept as the merge
        // into standard output, which never shows less than the copy does.
        if matches!(descriptor.as_str(), "1" | "2") || !glued_to_descriptor(&descriptor) {
            let ends = matches!(chars.get(index + 2), Some(')')) || boundary(chars.get(index + 2));
            if matches!(chars.get(index + 1), Some('1' | '2')) && ends {
                out.push_str(" 2>&1");
                return Some(index + 2);
            }
        }
        // `>& file` is the older spelling of `&> file`. A word that starts
        // with a digit or `-` copies, moves or closes a descriptor, and one a
        // descriptor precedes is an error in some shells and a file in others.
        index += 1;
        let word = chars[index..]
            .iter()
            .find(|value| !matches!(value, ' ' | '\t'))?;
        if glued_to_descriptor(&descriptor) || word.is_ascii_digit() || *word == '-' {
            return None;
        }
    } else if chars.get(index) == Some(&'>') {
        index += 1;
    } else if chars.get(index) == Some(&'|') && descriptor != "&" {
        // `>| file` is `> file` with the `noclobber` option set aside.
        index += 1;
    }
    if matches!(chars.get(index), Some('|' | '(' | '>' | '<' | '&')) {
        return None;
    }
    while matches!(chars.get(index), Some(' ' | '\t')) {
        index += 1;
    }
    let target_start = index;
    while chars
        .get(index)
        .is_some_and(|value| !value.is_whitespace() && !matches!(value, ';' | '|' | '&' | ')'))
    {
        index += 1;
    }
    let target: String = chars[target_start..index].iter().collect();
    if target == "/dev/null" {
        // Stderr-to-null is part of the read-only proof. Dropping it makes a
        // benign pipeline look like an unproven command.
        if descriptor == "2" {
            out.push_str("2>/dev/null");
        }
        out.push(' ');
        return Some(index);
    }
    if !safe_output_target(&target, context) {
        return None;
    }
    *bounded_writes &= bounded_write(&target, context);
    *temporary_writes &= crate::pretool::chain_temporary::temporary_file_target(
        &target,
        context.home_dir,
        context.cwd,
    );
    targets.push(target);
    out.push(' ');
    Some(index)
}

/// Whether [`remove_output_redirect`] wrote a copy other than `2>&1` as one.
/// A quoted `>&` counts too, which only gives up a route.
pub(in crate::pretool) fn respells_descriptor_copy(raw: &str) -> bool {
    raw.replace("2>&1", " ").contains(">&")
}

/// Whether the word before a `>` is the descriptor the redirect names.
fn glued_to_descriptor(word: &str) -> bool {
    word == "&" || (!word.is_empty() && word.chars().all(|value| value.is_ascii_digit()))
}

pub(in crate::pretool) fn remove_quoted_heredoc(
    chars: &[char],
    start: usize,
    out: &mut String,
    heredocs: &mut Vec<(String, bool)>,
) -> Option<usize> {
    if chars.get(start + 1) != Some(&'<') || chars.get(start + 2) == Some(&'<') {
        return None;
    }
    if !trailing_word(out).is_empty() {
        return None;
    }
    let mut index = start + 2;
    let strip_tabs = chars.get(index) == Some(&'-');
    if strip_tabs {
        index += 1;
    }
    while matches!(chars.get(index), Some(' ' | '\t')) {
        index += 1;
    }
    // An unquoted delimiter expands `$(...)` inside the body.
    let delimiter_quote = *chars
        .get(index)
        .filter(|value| matches!(value, '\'' | '"'))?;
    index += 1;
    let delimiter_start = index;
    while chars
        .get(index)
        .is_some_and(|value| value.is_ascii_alphanumeric() || *value == '_')
    {
        index += 1;
    }
    let delimiter: String = chars[delimiter_start..index].iter().collect();
    if delimiter.is_empty()
        || delimiter.len() > MAX_HEREDOC_DELIMITER
        || chars.get(index) != Some(&delimiter_quote)
        || !boundary(chars.get(index + 1))
    {
        return None;
    }
    heredocs.push((delimiter, strip_tabs));
    out.push(' ');
    Some(index + 1)
}

pub(in crate::pretool) fn skip_heredoc_bodies(
    chars: &[char],
    mut index: usize,
    heredocs: &mut Vec<(String, bool)>,
) -> Option<usize> {
    for (delimiter, strip_tabs) in heredocs.drain(..) {
        loop {
            if index >= chars.len() {
                return None;
            }
            let end = chars[index..]
                .iter()
                .position(|value| *value == '\n')
                .map_or(chars.len(), |offset| index + offset);
            let line: String = chars[index..end].iter().collect();
            let line = if strip_tabs {
                line.trim_start_matches('\t')
            } else {
                line.as_str()
            };
            let matched = line == delimiter;
            index = end + 1;
            if matched {
                break;
            }
        }
    }
    Some(index.min(chars.len()))
}

pub(in crate::pretool) fn trailing_word(out: &str) -> &str {
    let start = out
        .rfind(|value: char| value.is_whitespace() || matches!(value, ';' | '|'))
        .map_or(0, |position| position + 1);
    &out[start..]
}

pub(in crate::pretool) fn boundary(value: Option<&char>) -> bool {
    value.is_none_or(|value| value.is_whitespace() || matches!(value, ';' | '|' | '&' | '<' | '>'))
}
