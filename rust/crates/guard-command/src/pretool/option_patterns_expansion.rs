//! Expansions that can spell an option at the start of a word.
//!
//! `x=--pre=sh; rg "$x" src` shows the option in the assignment, but
//! `rg "${x:---pre=sh}" src` and `x=1; rg "${x:+--pre=sh}" src` hold it in the
//! expansion itself, `x=y-pre=sh; rg "${x/y/-}" src` builds it from a value
//! that starts with none, and `rg "$x--pre=sh" src` shows it once `$x` is
//! empty. A name the command never sets is trusted as `$x` is.

use super::set_to_an_option;

/// Whether the word `rest`, read from its first character that is not a quote,
/// may start with an option that runs a program.
pub(super) fn gives_an_option(rest: &str, fd: bool, command: &str) -> bool {
    match rest.strip_prefix('-') {
        // An option written out is left to the readers, unless an expansion
        // finishes its name.
        Some(after) => {
            let name = after.split('=').next().unwrap_or(after);
            (name.starts_with('-') && name.contains(['$', '`'])) || opens(after, fd, command)
        }
        None => begins(rest, fd, command),
    }
}

/// Whether the word starts with `${name…}` and anything but a plain name.
pub(super) fn has_an_operator(rest: &str) -> bool {
    rest.strip_prefix("${").is_some_and(|body| {
        let name = name_length(body);
        name == 0 || !body[name..].starts_with('}')
    })
}

/// What follows a dash that may start the word: another dash, or an expansion
/// that supplies one. `fd` starts programs from the short options `-x` and
/// `-X`, so for it any expansion or either letter will do.
fn opens(after: &str, fd: bool, command: &str) -> bool {
    let after = unquoted(after);
    if fd && after.starts_with(['$', '`']) {
        return true;
    }
    after.starts_with('$') && begins(after, fd, command)
}

/// Whether `text`, inside or at the start of a word, may come out with a
/// leading option.
fn begins(text: &str, fd: bool, command: &str) -> bool {
    let text = unquoted(text);
    if let Some(after) = text.strip_prefix('-') {
        return after.starts_with(['-', '\\'])
            || fd && after.starts_with(['x', 'X'])
            || opens(after, fd, command);
    }
    let Some(expansion) = text.strip_prefix('$') else {
        return false;
    };
    let Some(body) = expansion.strip_prefix('{') else {
        let name = name_length(expansion);
        return set_to_an_option(command, &expansion[..name])
            || name > 0 && begins(&expansion[name..], fd, command);
    };
    let Some(end) = closing_brace(body) else {
        return true;
    };
    let (inner, behind) = (&body[..end], &body[end + 1..]);
    // `${#x}` is a number.
    if inner.starts_with('#') {
        return false;
    }
    let name = name_length(inner);
    if name == 0 && !inner.starts_with(['@', '*']) {
        return true;
    }
    let (name, operator) = inner.split_at(name);
    set_to_an_option(command, name)
        || operator_gives_an_option(name, operator, fd, command)
        || begins(behind, fd, command)
}

/// Whether what follows the name in `${name…}` may supply the option: a word
/// used in place of the value, or a cut of a value the command sets.
fn operator_gives_an_option(name: &str, operator: &str, fd: bool, command: &str) -> bool {
    if operator.is_empty() {
        return false;
    }
    let plain = operator.strip_prefix(':').unwrap_or(operator);
    if let Some(word) = plain.strip_prefix(['-', '=', '+']) {
        let word = unquoted(word);
        return word.starts_with(['-', '\\', '`']) || begins(word, fd, command);
    }
    if plain.starts_with('?') {
        return false;
    }
    // Text put in place of what a pattern matches may be the dash itself.
    let replacement = operator
        .strip_prefix('/')
        .map(|cut| cut.trim_start_matches('/'))
        .and_then(|cut| cut.split_once('/'))
        .map_or("", |(_, replacement)| replacement);
    replacement.contains(['-', '$', '`', '\\']) || is_set(command, name)
}

/// Whether the command may set `name`, by an assignment or a builtin. Text
/// joined to a dot or a slash, as in `src/x.ts`, is part of a file name, and
/// an option's letters are followed by the name in `printf -vx`.
fn is_set(command: &str, name: &str) -> bool {
    command.match_indices(name).any(|(at, _)| {
        let (before, after) = (&command[..at], &command[at + name.len()..]);
        if after.starts_with(|c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '/')) {
            return false;
        }
        let word = before.trim_end_matches(|c: char| c.is_ascii_alphanumeric() || c == '_');
        if word.len() < before.len() {
            return word.ends_with('-');
        }
        !before.ends_with(['$', '{', '.', '/'])
    })
}

fn unquoted(text: &str) -> &str {
    text.trim_start_matches(['"', '\''])
}

fn name_length(text: &str) -> usize {
    text.find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .unwrap_or(text.len())
}

fn closing_brace(body: &str) -> Option<usize> {
    let mut depth = 0_usize;
    let mut characters = body.char_indices();
    while let Some((at, character)) = characters.next() {
        match character {
            '\\' => {
                characters.next();
            }
            '{' => depth += 1,
            '}' if depth == 0 => return Some(at),
            '}' => depth -= 1,
            _ => {}
        }
    }
    None
}
