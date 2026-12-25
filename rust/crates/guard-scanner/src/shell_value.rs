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
use crate::source_types::spells_a_phrase;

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
    if tail.contains(['\r', '\n'])
        || tail.starts_with([' ', '\t'])
        || !tail.trim_start_matches(['"', '\\']).starts_with('$')
    {
        return false;
    }
    // A command longer than the reader follows is not read, so a long line is
    // never copied once for each name on it.
    let Some(rest_of_line) = head(rest_of_line) else {
        return false;
    };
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

/// `.data.API_KEY` or `{.data.API_KEY}`: names joined by dots alone.
fn is_field_path(word: &str) -> bool {
    let path = word.strip_prefix("jsonpath=").unwrap_or(word);
    path.trim_start_matches('{').starts_with('.')
        && path
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_.{}[]".contains(&byte))
}

/// The part of a line the reader may need, or nothing when it may be cut in the
/// middle of the value.
fn head(rest_of_line: &str) -> Option<&str> {
    if rest_of_line.len() <= MAX_COMMAND_BYTES {
        return Some(rest_of_line);
    }
    let cut = rest_of_line
        .bytes()
        .take(MAX_COMMAND_BYTES)
        .rposition(|byte| byte == b' ')?;
    // The space stays, so what stands before it ends a word.
    rest_of_line.get(..=cut)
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
        Some(rest) => ends_word(rest.strip_prefix(['\'', '`']).unwrap_or(rest)),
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
    let mut prints = None;
    let mut printed_letters = 0;
    words.iter().all(|(word, quoted)| {
        let filter = word.contains(PATTERN_MARKS);
        if *quoted && word.contains(' ') && !filter && !word.contains('$') {
            return false;
        }
        if word.is_empty() && !quoted {
            // Text printed by one command joins what the next one prints.
            prints = None;
            return true;
        }
        // A printer inside a quoted word is not followed any further.
        if word.contains("$(") && word.split([' ', '(']).any(is_printer) {
            return false;
        }
        if let Some(formats) = &mut prints {
            // One phrase may be spread over several arguments. Only the first
            // one of `printf` is a format; `%` is text in every other.
            printed_letters += text_letters(word, std::mem::take(formats));
            if printed_letters > MAX_TEXT_LETTERS {
                return false;
            }
        }
        // `'{.data.key}'` and `'/^token/ {print $2}'` look something up; a
        // program that prints a text of its own, or spells a phrase, does not.
        if *quoted && !word.contains('/') && !is_field_path(word) && spells_a_phrase(word) {
            return false;
        }
        if *quoted && (is_slashed_phrase(word) || is_bare_text(word)) {
            return false;
        }
        if word
            .split("print")
            .skip(1)
            .any(|printed| printed.contains(['"', '\'']) && !prints_no_text(printed))
        {
            return false;
        }
        if prints.is_none() && is_printer(word) {
            prints = Some(word.ends_with("printf"));
        }
        word.split(|c: char| {
            c.is_whitespace() || PATTERN_MARKS.contains(&c) || "(){}]$;&'\"".contains(c)
        })
        .all(inert_word)
    })
}

/// Whether a quoted word is one name or slug, `'hunter2'` or
/// `'winter-harbour-29'`. Nothing in it says path, format or filter, and
/// `basename 'hunter2'` prints it.
fn is_bare_text(word: &str) -> bool {
    word.len() > 1
        && !word.starts_with(['-', '.'])
        && word
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.,:+@!~".contains(&b))
}

/// Whether a quoted word is a phrase with slashes for blanks,
/// `'correct/horse/battery/staple'`. A path from a known folder and one that
/// names a file with an ending are read as paths.
fn is_slashed_phrase(word: &str) -> bool {
    word.contains('/')
        && !word.starts_with('/')
        && word.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'/')
        && spells_a_phrase(&word.replace('/', " "))
}

/// The letters a printed mark may hold: `printf x` holds a place, and no
/// password is this short.
const MAX_TEXT_LETTERS: usize = 1;

/// Whether what a printer is handed is a variable, a format or a short mark.
fn prints_no_text(word: &str) -> bool {
    text_letters(word, true) <= MAX_TEXT_LETTERS
}

/// Steps over what follows the `%` of a format: `-10s`, `.8s`, `02x`, `lu`.
/// Anything longer is text of the word's own.
fn skip_conversion(characters: &mut std::iter::Peekable<std::str::Chars<'_>>) {
    let mut format = characters.clone();
    while format.next_if(|c| "-+ #0".contains(*c)).is_some() {}
    for part in 0..2 {
        if part == 1 && format.next_if_eq(&'.').is_none() {
            break;
        }
        for _ in 0..3 {
            format.next_if(|c| c.is_ascii_digit() || *c == '*');
        }
    }
    for _ in 0..2 {
        format.next_if(|c| "hlLqjzt".contains(*c));
    }
    if format
        .next()
        .is_some_and(|c| "diouxXeEfFgGaAcsqb%".contains(c))
    {
        *characters = format;
    }
}

/// How many letters and digits of its own a printed word holds. A pass phrase
/// stays one with a `%` or a `*` beside it. Conversions are none of it where
/// the word `formats`.
fn text_letters(word: &str, formats: bool) -> usize {
    let mut letters = 0;
    let mut characters = word.chars().peekable();
    while let Some(character) = characters.next() {
        match character {
            '%' if formats => skip_conversion(&mut characters),
            '\\' => {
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
            _ if !character.is_ascii() => return MAX_TEXT_LETTERS + 1,
            _ => {}
        }
    }
    letters
}

/// The words of a command, each with whether any of it was quoted, and an empty
/// word where one command ends. A nested substitution inside a quote is read as
/// part of its word. `$'…'` may spell any text with escapes, so one that is more
/// than a separator such as `$'\t'` leaves nothing to read.
fn words(command: &str) -> Option<Vec<(String, bool)>> {
    let mut words = Vec::new();
    let (mut word, mut quoted, mut quote) = (String::new(), false, None);
    for (at, character) in command.char_indices() {
        match quote {
            Some(open) if character == open => quote = None,
            Some(_) => word.push(character),
            None if matches!(character, '"' | '\'') => {
                // The dollar sign belongs to the quote, not to the text.
                if word.ends_with('$') {
                    word.pop();
                    let text = &command[at + 1..];
                    if character == '\''
                        && !["\\t'", "\\n'", "\\r'", "\\0'"]
                            .iter()
                            .any(|separator| text.starts_with(separator))
                    {
                        return None;
                    }
                }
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
    if edit.is_empty() {
        return true;
    }
    if let Some(default) = edit.strip_prefix(":-").or_else(|| edit.strip_prefix('-')) {
        return default.is_empty()
            || default
                .strip_prefix("${")
                .and_then(|inner| inner.strip_suffix('}'))
                .is_some_and(inert_expansion);
    }
    let few = |text: &str, most: usize| {
        text.len() <= 16
            && !text.contains("${")
            && !text.contains("$(")
            && text.bytes().filter(u8::is_ascii_digit).count() <= 2
            && text.bytes().filter(u8::is_ascii_alphanumeric).count() <= most
    };
    // `#Bearer ` and `%$'\n'` take text away. `//%/%25` puts text in, and may
    // put in no more than an escape.
    if edit.starts_with(['#', '%']) {
        return few(edit, 6);
    }
    edit.strip_prefix('/').is_some_and(|edit| {
        let edit = edit.strip_prefix('/').unwrap_or(edit);
        let (from, to) = edit.split_once('/').unwrap_or((edit, ""));
        few(from, 6) && few(to, 2)
    })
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
