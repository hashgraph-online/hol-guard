//! The commands a shell text runs one level inside it.
//!
//! The piece reader splits a script at its separators, but a command can also
//! sit inside another one: in a substitution, behind a loop or conditional
//! word, in a group, a subshell or a function body, or as the program `xargs`
//! runs. `state=$(ssh web-1 uptime)` and `cat hosts | xargs -I{} ssh {} uptime`
//! each run a remote command, yet named no rule, so a disabled permission for
//! the remote login did not block them.
//!
//! What is read here only adds rule matches, so a command this misses leaves
//! the decision as it was, and one it finds can only tighten it. A match
//! counts segments of the command inside, not of the text around it, so a
//! permission the user enabled covers no segment through one (see `own`).

use super::wrapped::{runs_a_wrapper, wrapped_command};
use super::xargs::{command_index, xargs_command};

/// Words a command follows in the same statement.
pub(super) const LEADING_WORDS: &[&str] = &[
    "do", "then", "else", "elif", "while", "until", "if", "!", "time", "coproc", "{",
];

/// Words that open a compound command, which a pipe can feed.
const COMPOUND_WORDS: &[&str] = &["while", "until", "if", "for", "case", "{"];

/// The commands found one level inside `text`, in the order they are written.
pub(super) fn nested_commands(text: &str) -> Vec<String> {
    let written = without_quoted_body(text);
    let text = written.as_deref().unwrap_or(text);
    // A comment runs nothing. A text that still has a heredoc keeps its own,
    // since a `#` in the body or the delimiter starts no comment.
    let code = (!text.contains("<<"))
        .then(|| super::functions::without_comments(text))
        .flatten();
    let text = code.as_deref().unwrap_or(text);
    let mut found: Vec<String> = crate::data_flow::extract_command_substitution_spans(text)
        .into_iter()
        .map(|span| span.body)
        .collect();
    found.extend(process_substitutions(text));
    let stages = crate::data_flow::split_top_level_pipes(text);
    if stages.len() > 1 {
        // Only a stage that holds a command of its own is read apart. A plain
        // one is not: `cat run.sh | ssh web-1` alone would read as a login
        // with nobody typing.
        found.extend(stages.into_iter().filter(|stage| {
            opens_a_compound(stage)
                || xargs_command(stage).is_some()
                || wrapped_command(stage).is_some()
        }));
    } else if let Some(inside) = xargs_command(text).or_else(|| behind_an_opener(text)) {
        found.push(inside.to_owned());
    } else if let Some(inside) = wrapped_command(text) {
        found.push(inside);
    } else {
        found.extend(trap_action(text));
        found.extend(find_actions(text));
    }
    found.retain(|inside| !inside.trim().is_empty() && inside.len() < text.len());
    found
}

/// `text` without the body of the heredoc its first line opens with a quoted
/// delimiter: the shell expands nothing there, so `$(ssh web-1 uptime)` in it
/// is written out as it stands.
fn without_quoted_body(text: &str) -> Option<String> {
    let heredoc = super::heredoc::first_heredoc(text).filter(|heredoc| heredoc.quoted)?;
    let mut lines = heredoc.body.split('\n');
    lines.by_ref().find(|line| {
        line.trim_start_matches('\t') == heredoc.delimiter || *line == heredoc.delimiter
    });
    let mut written = format!("{}{}", heredoc.before, heredoc.trailing);
    for line in lines {
        written.push('\n');
        written.push_str(line);
    }
    Some(written)
}

/// Whether a text the parser models exactly may still hold a command it reads
/// as an operand.
pub(super) fn may_hold_a_command(text: &str) -> bool {
    ["<(", ">(", "-exec", "-ok"]
        .iter()
        .any(|mark| text.contains(mark))
        || text.match_indices("trap").any(|(at, word)| {
            text[at + word.len()..]
                .starts_with(|next: char| next.is_whitespace() || matches!(next, '"' | '\'' | '\\'))
        })
        || runs_a_wrapper(text)
}

/// The bodies of each `<(...)` and `>(...)` outside quotes.
fn process_substitutions(text: &str) -> Vec<String> {
    let characters: Vec<char> = text.chars().collect();
    let mut bodies = Vec::new();
    let (mut quote, mut index) = (None, 0);
    while index < characters.len() {
        let character = characters[index];
        index += 1;
        match quote {
            Some('\'') if character != '\'' => continue,
            _ if character == '\\' => index += 1,
            Some(open) if character == open => quote = None,
            None if matches!(character, '"' | '\'') => quote = Some(character),
            None if matches!(character, '<' | '>') && characters.get(index) == Some(&'(') => {
                let Some(close) = super::substitution::closing_parenthesis(&characters, index + 1)
                else {
                    continue;
                };
                bodies.push(characters[index + 1..close].iter().collect());
                index = close + 1;
            }
            _ => {}
        }
    }
    bodies
}

/// The command `trap 'command' EXIT` runs later. The words are split as the
/// shell splits them, so a tab or another way to quote the action changes
/// nothing.
fn trap_action(text: &str) -> Option<String> {
    if !text.contains("trap") {
        return None;
    }
    // Each word is read alone, so what follows the handler cannot hide it.
    let words: Vec<String> = spelled_words(text)
        .into_iter()
        .map_while(|word| {
            crate::codex_output_py::shlex_split(word)?
                .into_iter()
                .next()
        })
        .collect();
    let spelled: Vec<&str> = words.iter().map(String::as_str).collect();
    let mut operands = words.iter().skip(command_index(&spelled)?);
    if operands.next()? != "trap" {
        return None;
    }
    // `-l` and `-p` list signals and handlers, and `-` clears one.
    operands
        .find(|word| *word != "--")
        .filter(|action| !action.starts_with('-'))
        .cloned()
}

/// The commands the actions of a `find` run for each file, each up to the `;`
/// or `+` that ends it.
fn find_actions(text: &str) -> Vec<String> {
    if !text.contains("find") {
        return Vec::new();
    }
    let words = spelled_words(text);
    let runs_find = command_index(&words)
        .and_then(|index| words[index].rsplit('/').next())
        .is_some_and(|program| program == "find");
    if !runs_find {
        return Vec::new();
    }
    let offset = |word: &str| word.as_ptr() as usize - text.as_ptr() as usize;
    let mut actions = Vec::new();
    let mut rest = words.as_slice();
    while let Some(at) = rest
        .iter()
        .position(|word| super::EXEC_ACTIONS.contains(word))
    {
        rest = &rest[at + 1..];
        let end = rest
            .iter()
            .position(|word| matches!(*word, "\\;" | "';'" | "\";\"" | "+"))
            .unwrap_or(rest.len());
        if let (Some(first), Some(last)) = (rest.first(), rest[..end].last()) {
            actions.push(text[offset(first)..offset(last) + last.len()].to_owned());
        }
        rest = &rest[end..];
    }
    actions
}

/// The words of `text` as they are written, quotes included. A blank inside
/// quotes or after a backslash ends no word, so `-printf ' -exec a +'` holds
/// no `-exec` word.
pub(super) fn spelled_words(text: &str) -> Vec<&str> {
    let mut words = Vec::new();
    let (mut start, mut at) = (None, 0);
    while let Some(next) = text[at..].chars().next() {
        if next.is_whitespace() {
            words.extend(start.take().map(|from| &text[from..at]));
            at += next.len_utf8();
            continue;
        }
        start.get_or_insert(at);
        at += next.len_utf8();
        let rest = &text[at..];
        at += match next {
            '\\' => rest.chars().next().map_or(0, char::len_utf8),
            '"' | '\'' => {
                super::bound::closing_quote(rest, next).map_or(rest.len(), |close| close + 1)
            }
            _ => 0,
        };
    }
    words.extend(start.map(|from| &text[from..]));
    words
}

fn opens_a_compound(stage: &str) -> bool {
    let stage = stage.trim_start();
    stage.starts_with('(')
        || stage
            .split_whitespace()
            .next()
            .is_some_and(|word| COMPOUND_WORDS.contains(&word))
}

/// The text behind one leading `do`, `if`, `{`, `(` or function header.
fn behind_an_opener(text: &str) -> Option<&str> {
    let text = text.trim();
    if let Some(inside) = text.strip_prefix('(') {
        // Text after the last `)` can only be redirects, which run nothing.
        return Some(inside.rfind(')').map_or(inside, |close| &inside[..close]));
    }
    let end = text.find(char::is_whitespace).unwrap_or(text.len());
    if LEADING_WORDS.contains(&&text[..end]) {
        return Some(without_closing_brace(&text[end..], &text[..end] == "{"));
    }
    function_body(text).map(|body| without_closing_brace(body, true))
}

/// `text` without the `}` that closes the group it was taken from. The
/// splitter ends a statement at the `;` before it, so it is there only when
/// the closing brace is written without one.
fn without_closing_brace(text: &str, group: bool) -> &str {
    let text = text.trim();
    match text.strip_suffix('}') {
        Some(body) if group && body.ends_with([' ', '\t', '\n', ';']) => body.trim_end(),
        _ => text,
    }
}

/// What follows `name() {` or `function name {`.
fn function_body(text: &str) -> Option<&str> {
    let (header, body) = text.split_once('{')?;
    let keyword = header
        .strip_prefix("function")
        .filter(|rest| rest.starts_with([' ', '\t']));
    let name = keyword.unwrap_or(header).trim();
    let named = match name.strip_suffix(')') {
        Some(open) => open.trim_end().strip_suffix('(')?.trim_end(),
        None if keyword.is_some() => name,
        None => return None,
    };
    let plain = !named.is_empty()
        && named
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.' | b':'));
    (plain && body.starts_with(char::is_whitespace)).then_some(body)
}
