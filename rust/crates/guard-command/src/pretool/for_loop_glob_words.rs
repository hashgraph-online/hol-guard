//! `for f in *.md; do wc -l < "$f"; done` counts the lines of each Markdown
//! file. The unroller writes a pattern word out unexpanded, which is the
//! same work only where the body hands the variable to a command as a whole
//! word. A redirection opens one file, and refuses a pattern that matches
//! more than one, and a substitution reads the word in a shell of its own, so
//! a body that does either kept the loop in review.
//!
//! The shell expands every loop word before the first pass runs, so the loop
//! is the same loop written over the names each pattern matches. This pass
//! lists the working directory with the reader glob proof, which admits a
//! pattern only when every name it can match is a bounded, non-sensitive
//! regular file, and writes those names into the header. The written loop is
//! then judged by the ordinary unroller and proofs, name by name.
//!
//! Only a loop that opens the command is read, so no earlier step can add an
//! entry before the header expands. Only bare patterns of plain characters,
//! `*` and `?` are read, and only names made of plain characters are written
//! out, so no name splits, expands or reads as an option. The proof matches
//! a superset of what the shell matches, so the written loop may run its body
//! for a name the shell would skip; every such name is proven like the rest.
//! Anything else, or more names than the unroller writes out, keeps the
//! review.

/// The most words written into one loop, the unroller's own word bound.
const MAX_WORDS: usize = 32;

/// `command` with each pattern in its leading `for NAME in WORD...;` header
/// written out as the names it matches in the working directory; `None` when
/// the command opens with no such loop or any pattern cannot be written out.
pub(super) fn expand(command: &str, context: super::PathContext<'_>) -> Option<String> {
    let trimmed = command.trim_start();
    let rest = trimmed.strip_prefix("for")?;
    if !rest.starts_with([' ', '\t']) {
        return None;
    }
    let rest = rest.trim_start_matches([' ', '\t']);
    let name_end = rest.find([' ', '\t'])?;
    let name = &rest[..name_end];
    if name.is_empty()
        || name.starts_with(|c: char| c.is_ascii_digit())
        || !name.chars().all(|c| c == '_' || c.is_ascii_alphanumeric())
    {
        return None;
    }
    let rest = rest[name_end..]
        .trim_start_matches([' ', '\t'])
        .strip_prefix("in")?;
    if !rest.starts_with([' ', '\t']) {
        return None;
    }
    let list_end = rest.find([';', '\n'])?;
    let (list, after) = rest.split_at(list_end);
    if !after
        .trim_start_matches([';', '\n', ' ', '\t'])
        .strip_prefix("do")
        .is_some_and(|body| body.starts_with([' ', '\t', '\n']))
    {
        return None;
    }
    let mut words = Vec::new();
    let mut patterned = false;
    for word in list.split([' ', '\t']).filter(|word| !word.is_empty()) {
        if !word.chars().all(|c| plain(c) || matches!(c, '*' | '?')) || word.starts_with('-') {
            return None;
        }
        // The bound is checked as the list grows, so a header that repeats a
        // pattern stops listing the directory once it is past the bound.
        if words.len() >= MAX_WORDS {
            return None;
        }
        if !word.contains(['*', '?']) {
            words.push(word.to_owned());
            continue;
        }
        patterned = true;
        let mut names = super::safe_reads::glob_file_matches(word, context)?;
        if !names
            .iter()
            .all(|name| !name.starts_with('-') && name.chars().all(plain))
        {
            return None;
        }
        names.sort();
        words.extend(names);
        if words.len() > MAX_WORDS {
            return None;
        }
    }
    if !patterned || words.is_empty() || words.len() > MAX_WORDS {
        return None;
    }
    let opened = command.len() - trimmed.len();
    let header_start = opened + (trimmed.len() - rest.len());
    Some(format!(
        "{} {}{}",
        &command[..header_start],
        words.join(" "),
        after
    ))
}

/// The list a `for` loop unrolls to: written over its own words when they
/// are plain, otherwise over the names its patterns match ([`expand`]).
pub(super) fn unrolled(
    command: &str,
    context: super::PathContext<'_>,
    home_dir: Option<&str>,
) -> Option<String> {
    super::for_loop_unroll::unroll_at(command, home_dir)
        .or_else(|| super::for_loop_unroll::unroll_at(&expand(command, context)?, home_dir))
}

/// A character that stays one literal word wherever the shell reads it.
fn plain(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-' | '+' | '@' | '%' | ',')
}

#[cfg(test)]
#[path = "for_loop_glob_words_tests.rs"]
mod tests;
