//! `NAME=value` settings in front of a list, written into the list.
//!
//! An AppContainer has no shell to keep a variable, so `D=src; python3 $D/a.py`
//! is read as `python3 src/a.py`. The value is plain text no shell expands, and
//! every reference to the name is an ordinary `$NAME` or `${NAME}`, so both
//! texts run the same words. The hook judges the written-out list and the
//! sandbox runs it.
//!
//! A child process sees a shell variable only when the shell inherited it, so
//! a name that steers the shell, a loader or a tool is never read here.
use crate::pretool::generic::chain_literals::ordinary_name;

/// The most settings one list may open with.
const MAX_SETTINGS: usize = 8;
const MAX_VALUE: usize = 256;
/// Windows' own names, which a child process inherits.
const HOST_NAMES: [&str; 9] = [
    "TEMP",
    "TMP",
    "USERPROFILE",
    "HOMEDRIVE",
    "HOMEPATH",
    "APPDATA",
    "LOCALAPPDATA",
    "SYSTEMROOT",
    "COMSPEC",
];
/// Words that are syntax when written out and ordinary words when expanded.
const KEYWORDS: [&str; 16] = [
    "case", "coproc", "do", "done", "elif", "else", "esac", "fi", "for", "function", "if", "in",
    "select", "then", "until", "while",
];

fn name_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

/// The name at the start of `text`.
fn leading_name(text: &str) -> &str {
    let end = text.bytes().take_while(|byte| name_byte(*byte)).count();
    if text.starts_with(|first: char| first.is_ascii_digit()) {
        return "";
    }
    &text[..end]
}

fn plain(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_VALUE
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-/:".contains(&byte))
        && !KEYWORDS.contains(&value)
        && value != "time"
}

/// The setting `text` opens with, and what follows its `;`, `&&` or line end.
fn setting(text: &str) -> Option<(&str, &str, &str)> {
    let name = leading_name(text);
    let rest = text[name.len()..].strip_prefix('=')?;
    if name.is_empty()
        || !ordinary_name(name)
        || HOST_NAMES.contains(&name.to_ascii_uppercase().as_str())
        // The sandbox hands these on, so a program would see the old value.
        || crate::contained_argv::WINDOWS_SINK_ENVIRONMENT
            .iter()
            .any(|kept| kept.eq_ignore_ascii_case(name))
    {
        return None;
    }
    let (value, rest) = match rest.chars().next()? {
        quote @ ('"' | '\'') => rest[1..].split_once(quote)?,
        _ => rest.split_at(rest.find([' ', '\t', ';', '&', '\n'])?),
    };
    let rest = rest.trim_start_matches([' ', '\t']);
    let rest = rest
        .strip_prefix("&&")
        .or_else(|| rest.strip_prefix(';'))
        .or_else(|| rest.strip_prefix('\n'))?;
    // `;;` and `;&` belong to a `case`.
    (!rest.starts_with([';', '&'])).then_some((name, value, rest.trim_start()))
}

/// `body` with every `$NAME` the settings hold written out, or `None` when a
/// use of one is not plain.
fn write_out(body: &str, settings: &[(&str, &str)]) -> Option<String> {
    let mut text = String::with_capacity(body.len());
    let (mut single, mut double) = (false, false);
    let mut rest = body;
    while let Some(next) = rest.chars().next() {
        if single {
            single = next != '\'';
        } else {
            // A heredoc's text begins on the next line. Nothing from there on
            // is written out, so no setting may be used there.
            if !double && rest.starts_with("<<") {
                let (line, after) = rest.split_once('\n')?;
                let used = |text: &str| settings.iter().any(|(name, _)| mentions(text, name));
                if used(line) || used(after) {
                    return None;
                }
                text.push_str(rest);
                return Some(text);
            }
            match next {
                '\'' if !double => single = true,
                '"' => double = !double,
                '\\' | '`' => return None,
                '#' if !double => return None,
                // `{1..$N}` is taken apart before the value is known.
                '{' if !double && !rest[1..].starts_with([' ', '\t', '\n']) => return None,
                '$' => {
                    let after = &rest[1..];
                    if after.starts_with(['(', '\'', '"']) {
                        return None;
                    }
                    let braced = after.strip_prefix('{');
                    let name = leading_name(braced.unwrap_or(after));
                    if let Some((_, value)) = settings.iter().find(|(known, _)| *known == name) {
                        let mut tail = &braced.unwrap_or(after)[name.len()..];
                        if braced.is_some() {
                            tail = tail.strip_prefix('}')?;
                        }
                        // `~$NAME`, `$NAME>out` and `$NAME=x` read otherwise once
                        // the value is text of its own.
                        if text.ends_with('~') || tail.starts_with(['[', '=', ':', '>', '<']) {
                            return None;
                        }
                        text.push_str(value);
                        rest = tail;
                        continue;
                    }
                    if braced.is_some() {
                        return None;
                    }
                }
                _ => {}
            }
        }
        text.push(next);
        rest = &rest[next.len_utf8()..];
    }
    (!single && !double).then_some(text)
}

/// Whether `text` holds `name` as a whole word, used or set again.
fn mentions(text: &str, name: &str) -> bool {
    text.match_indices(name).any(|(at, _)| {
        !text[..at].bytes().next_back().is_some_and(name_byte)
            && !text[at + name.len()..]
                .bytes()
                .next()
                .is_some_and(name_byte)
    })
}

/// Whether `body` names `name` other than to use its value, such as `NAME=`,
/// `for NAME in` or `read NAME`.
fn named_otherwise(body: &str, name: &str) -> bool {
    let body = body.replace(&format!("${{{name}}}"), " ");
    body.match_indices(name).any(|(at, _)| {
        !body[..at].ends_with('$')
            && !body[..at].bytes().next_back().is_some_and(name_byte)
            && !body[at + name.len()..]
                .bytes()
                .next()
                .is_some_and(name_byte)
    })
}

/// `NAME=value; LIST` as `LIST` with the values written out, or `None` when
/// the text does not open with such a setting or is not read in full.
pub(in crate::pretool) fn written_out(command: &str) -> Option<String> {
    let mut rest = command.trim_start();
    if !rest.is_ascii() && !rest.contains("<<") || rest.contains('\r') {
        return None;
    }
    let mut settings: Vec<(&str, &str)> = Vec::new();
    while let Some((name, value, after)) = setting(rest) {
        if !plain(value)
            || settings.len() == MAX_SETTINGS
            || settings.iter().any(|(known, _)| *known == name)
        {
            return None;
        }
        settings.push((name, value));
        rest = after;
    }
    if settings.is_empty() || rest.is_empty() {
        return None;
    }
    if settings.iter().any(|(name, _)| named_otherwise(rest, name)) {
        return None;
    }
    write_out(rest, &settings)
}

#[cfg(test)]
#[path = "windows_workspace_assigned_tests.rs"]
mod tests;
