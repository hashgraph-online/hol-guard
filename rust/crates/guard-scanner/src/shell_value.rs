//! A shell credential filled from a lookup with quoted arguments, or from
//! another variable.
//!
//! `command_value` reads a substitution whose words are all bare. Scripts and
//! credential helpers also write `echo "password=$(gh auth token)"`,
//! `API_KEY="$(kubectl get secret app -o jsonpath='{.data.key}' | base64 -d)"`,
//! `TOKEN="$(<"$folder/token")"`, `token="${token//%/%25}"` and
//! `GH_TOKEN=$token gh api …`. None of them spells the credential.
//!
//! A quoted argument counts as inert when it names a variable or is a filter
//! or format, and each of its words passes the rule for bare words. A printer
//! may print variables only. A default that spells a value stays a finding.

use crate::command_value::{ends_word, inert_word, MAX_COMMAND_BYTES, PRINTERS};

/// Marks of a filter, a format or a pattern, which a pass phrase has not.
const PATTERN_MARKS: [char; 8] = ['{', '[', '%', '\\', '*', '^', '|', '?'];

/// Names a shell variable that holds a credential goes by.
const CREDENTIAL_NAMES: [&str; 7] = [
    "token",
    "secret",
    "password",
    "passwd",
    "key",
    "auth",
    "credential",
];

/// Whether a credential assignment match takes its value from a command or a
/// variable, with nothing literal beside it.
pub(crate) fn is_lookup(matched: &str, rest_of_line: &str) -> bool {
    let Some(index) = matched.find('=') else {
        return false;
    };
    let tail = &matched[index + 1..];
    if tail.contains(['\r', '\n']) || tail.starts_with([' ', '\t']) {
        return false;
    }
    let mut line = String::with_capacity(tail.len() + rest_of_line.len());
    line.push_str(tail);
    line.push_str(rest_of_line);
    let quoted = line.starts_with('"');
    let opened = line.strip_prefix('"').unwrap_or(&line);
    let opened = opened.strip_prefix('\\').unwrap_or(opened);
    if let Some(command) = opened.strip_prefix("$(") {
        return closing(command, b')').is_some_and(|end| {
            word_ends(&command[end + 1..], quoted) && inert_command(&command[..end])
        });
    }
    if let Some(expansion) = opened.strip_prefix("${") {
        return closing(expansion, b'}').is_some_and(|end| {
            word_ends(&expansion[end + 1..], quoted) && inert_expansion(&expansion[..end])
        });
    }
    opened
        .strip_prefix('$')
        .is_some_and(|name| names_a_credential(name, quoted))
}

/// Whether nothing is joined to the value. A quote right after an unquoted
/// one closes the string around the whole assignment.
fn word_ends(after: &str, quoted: bool) -> bool {
    let joined = after.trim_start_matches(['"', ' ']);
    if ["+", "||", "??", "or ", "."].iter().any(|operator| {
        joined
            .strip_prefix(operator)
            .is_some_and(|next| next.trim_start().starts_with(['"', '\'', '`']))
    }) {
        return false;
    }
    match after.strip_prefix('"') {
        Some(rest) => ends_word(rest) || rest.starts_with(['\'', '`']),
        None => !quoted && ends_word(after),
    }
}

/// The byte that closes a bracket opened just before `code`, reading quotes
/// and the brackets inside.
fn closing(code: &str, close: u8) -> Option<usize> {
    let mut waiting = vec![close];
    let bytes = code.as_bytes();
    let mut at = 0usize;
    while at < bytes.len().min(MAX_COMMAND_BYTES) {
        let byte = bytes[at];
        let last = *waiting.last()?;
        if byte == b'\\' && last != b'\'' {
            at += 2;
            continue;
        }
        if byte == last {
            waiting.pop();
            if waiting.is_empty() {
                return Some(at);
            }
        } else if last != b'\'' {
            match byte {
                b'$' if bytes.get(at + 1) == Some(&b'(') => {
                    waiting.push(b')');
                    at += 1;
                }
                b'$' if bytes.get(at + 1) == Some(&b'{') => {
                    waiting.push(b'}');
                    at += 1;
                }
                b'"' => waiting.push(b'"'),
                b'\'' if last != b'"' => waiting.push(b'\''),
                b'(' if last == b')' => waiting.push(b')'),
                _ => {}
            }
        }
        at += 1;
    }
    None
}

/// Whether a command is made of names, flags, paths, variables and filters.
fn inert_command(command: &str) -> bool {
    if command.contains("<<") || command.contains('`') {
        return false;
    }
    let Some(words) = words(command) else {
        return false;
    };
    let is_printer = |word: &str| PRINTERS.contains(&word.rsplit('/').next().unwrap_or(word));
    let mut prints = false;
    words.iter().all(|(word, quoted)| {
        let filter = word.contains(PATTERN_MARKS);
        if *quoted && word.contains(' ') && !filter && !word.contains('$') {
            return false;
        }
        if word.is_empty() && !quoted {
            prints = false;
            return true;
        }
        // A printer inside a quoted word is not followed any further.
        if word.contains("$(") && word.split([' ', '(']).any(is_printer) {
            return false;
        }
        if prints && !word.starts_with('-') && !prints_no_text(word) {
            return false;
        }
        prints = prints || is_printer(word);
        word.split(|c: char| {
            c.is_whitespace() || PATTERN_MARKS.contains(&c) || "(){}]$;&'\"".contains(c)
        })
        .all(inert_word)
    })
}

/// Whether what a printer is handed is a variable, a format or a short mark. A
/// pass phrase stays one with a `%` or a `*` beside it.
fn prints_no_text(word: &str) -> bool {
    let mut letters = 0;
    let mut characters = word.chars().peekable();
    while let Some(character) = characters.next() {
        match character {
            '%' | '\\' => {
                characters.next();
            }
            '$' => {
                characters.next_if_eq(&'{');
                while characters
                    .next_if(|c| c.is_ascii_alphanumeric() || *c == '_')
                    .is_some()
                {}
            }
            _ if character.is_ascii_alphanumeric() => letters += 1,
            _ if !character.is_ascii() => return false,
            _ => {}
        }
    }
    letters <= 6
}

/// The words of a command, each with whether any of it was quoted, and an empty
/// word where one command ends. A nested substitution inside a quote is read as
/// part of its word.
fn words(command: &str) -> Option<Vec<(String, bool)>> {
    let mut words = Vec::new();
    let (mut word, mut quoted, mut quote) = (String::new(), false, None);
    for character in command.chars() {
        match quote {
            Some(open) if character == open => quote = None,
            Some(_) => word.push(character),
            None if matches!(character, '"' | '\'') => {
                quote = Some(character);
                quoted = true;
            }
            None if character.is_whitespace() || "|;&()<>".contains(character) => {
                if !word.is_empty() {
                    words.push((std::mem::take(&mut word), quoted));
                }
                quoted = false;
                if "|;&()".contains(character) {
                    words.push((String::new(), false));
                }
            }
            None => word.push(character),
        }
    }
    if quote.is_some() {
        return None;
    }
    if !word.is_empty() {
        words.push((word, quoted));
    }
    Some(words)
}

/// The inside of `${…}`: a name alone, a name with an edit of its own text, or
/// a name whose default is empty or another variable.
fn inert_expansion(expansion: &str) -> bool {
    let end = expansion
        .bytes()
        .position(|byte| !(byte.is_ascii_alphanumeric() || byte == b'_'))
        .unwrap_or(expansion.len());
    let (name, edit) = expansion.split_at(end);
    if name.is_empty() || name.starts_with(|c: char| c.is_ascii_digit()) {
        return false;
    }
    if let Some(default) = edit.strip_prefix(":-").or_else(|| edit.strip_prefix('-')) {
        return default.is_empty()
            || default
                .strip_prefix("${")
                .and_then(|inner| inner.strip_suffix('}'))
                .is_some_and(inert_expansion);
    }
    // An edit of a few characters (`//%/%25`, `#Bearer `, `%$'\n'`).
    edit.starts_with(['/', '#', '%'])
        && edit.len() <= 16
        && edit.bytes().filter(u8::is_ascii_digit).count() <= 2
        && edit.bytes().filter(u8::is_ascii_alphanumeric).count() <= 6
}

/// `$token gh api …`: a bare variable named for a credential in front of the
/// command it is set for. Any other word after `$` may be a password that
/// starts with a dollar sign.
fn names_a_credential(name: &str, quoted: bool) -> bool {
    let end = name
        .bytes()
        .position(|byte| !(byte.is_ascii_alphabetic() || byte == b'_'))
        .unwrap_or(name.len());
    let (name, after) = name.split_at(end);
    let one_case = !name.bytes().any(|byte| byte.is_ascii_lowercase())
        || !name.bytes().any(|byte| byte.is_ascii_uppercase());
    one_case
        && word_ends(after, quoted)
        && name
            .to_ascii_lowercase()
            .rsplit('_')
            .next()
            .is_some_and(|last| CREDENTIAL_NAMES.contains(&last))
}

#[cfg(test)]
#[path = "shell_value_tests.rs"]
mod tests;
