//! Raw-text destructive and exfiltration floors, read the way PowerShell and
//! ANSI-C words spell a command.
//!
//! The text floors look for POSIX spellings (`rm -rf`, `curl --data`), which
//! PowerShell spells differently. For the PowerShell dialect the same checks
//! also run over the canonical POSIX-shaped segments, and recursive deletes of
//! a drive or home root are recognized explicitly.
//!
//! In a POSIX shell, Git Bash included, an ANSI-C word such as `$'rm'` runs
//! the program it spells, so the destructive floor also reads the command with
//! each such word written as the word it spells.

use crate::CanonicalCommandV1;

fn canonical_text(model: &CanonicalCommandV1) -> Option<String> {
    (model.dialect == "powershell").then(|| {
        model
            .segments
            .iter()
            .map(|segment| segment.tokens.join(" "))
            .collect::<Vec<_>>()
            .join("; ")
    })
}

/// The command with each ANSI-C word, `$'…'`, written as the word it spells,
/// or `None` when it has none. `$'rm'` and `$'\x72m'` run `rm`, so a floor
/// that reads the command as written asks of the spelled-out word what it asks
/// of the plain one. An unquoted backslash escape is written as the character
/// it escapes, so `$'r'\m` reads as `rm`, as the shell reads it.
///
/// Quotes and substitutions are followed the way the shell nests them: a `$'`
/// inside single quotes spells no such word and stays as written, while a
/// `$(…)` or backquoted command inside double quotes is read again from its
/// own start. Inside double quotes a `$'…'` that spells a plain word is
/// written as that word, since `bash -c "$'rm' -rf ~/notes"` hands it to a
/// shell that reads it as `rm`; any other stays as written. A comment is
/// copied as written. A command without `$'` is unchanged, so this adds no
/// reading of plain text.
///
/// Every dialect is read this way. On Windows a command the POSIX reader
/// refuses is read again as PowerShell, while Git Bash may be the shell that
/// runs it, and this text only ever adds a block.
fn ansi_c_spelled_text(model: &CanonicalCommandV1) -> Option<String> {
    if !model.normalized_text.contains("$'") {
        return None;
    }
    let chars: Vec<char> = model.normalized_text.chars().collect();
    let mut text = String::with_capacity(chars.len());
    // What is open, innermost last: a quote (`'`, `"`) or a command read on
    // its own (`(` for a group or `$(…)`, `` ` `` for a backquoted command).
    let mut open: Vec<char> = Vec::new();
    let mut spelled = false;
    let mut index = 0;
    while index < chars.len() {
        let current = chars[index];
        let next = chars.get(index + 1).copied();
        let context = open.last().copied();
        let mut step = 1;
        match (context, current) {
            (Some('\''), '\'') => {
                open.pop();
                text.push(current);
            }
            (Some('\''), _) => text.push(current),
            (Some('"'), '"') => {
                open.pop();
                text.push(current);
            }
            (Some('"'), '\\') if matches!(next, Some('$' | '`' | '"' | '\\' | '\n')) => {
                text.extend(next.filter(|escaped| *escaped != '\n'));
                step = 2;
            }
            (Some('"'), '$') if next == Some('(') => {
                open.push('(');
                text.push_str("$(");
                step = 2;
            }
            (Some('"'), '`') => {
                open.push('`');
                text.push(current);
            }
            (Some('"'), '$') if next == Some('\'') => {
                match crate::parser_segments::ansi_c_word(&chars, index) {
                    Some((word, close)) if is_plain_word(&word) => {
                        text.push_str(&word);
                        spelled = true;
                        step = close + 1 - index;
                    }
                    _ => text.push(current),
                }
            }
            (Some('"'), _) => text.push(current),
            (_, '\\') => {
                text.extend(next.filter(|escaped| *escaped != '\n'));
                step = 2;
            }
            (_, '\'' | '"') => {
                open.push(current);
                text.push(current);
            }
            (Some('`'), '`') | (Some('('), ')') => {
                open.pop();
                text.push(current);
            }
            (_, '`' | '(') => {
                open.push(current);
                text.push(current);
            }
            (_, '$') if matches!(next, Some('$' | '(')) => {
                if next == Some('(') {
                    open.push('(');
                }
                text.push(current);
                text.extend(next);
                step = 2;
            }
            (_, '#') if starts_a_word(&chars, index) => {
                let end = chars[index..]
                    .iter()
                    .position(|character| *character == '\n')
                    .map_or(chars.len(), |offset| index + offset);
                text.extend(&chars[index..end]);
                step = end - index;
            }
            (_, '$') if next == Some('\'') => {
                if let Some((word, close)) = crate::parser_segments::ansi_c_word(&chars, index) {
                    push_spelled_word(&mut text, &word);
                    spelled = true;
                    step = close + 1 - index;
                } else {
                    let close = ansi_c_word_close(&chars, index);
                    text.extend(&chars[index..=close]);
                    step = close + 1 - index;
                }
            }
            _ => text.push(current),
        }
        index += step;
    }
    spelled.then_some(text)
}

/// Where the ANSI-C word that starts at `dollar` closes, found by the shell's
/// own rule (a backslash escapes the next character) even when an escape in
/// it cannot be decoded, so `$'\q\''` is skipped as one word and the quotes
/// after it keep their meaning. An unclosed word runs to the end.
fn ansi_c_word_close(chars: &[char], dollar: usize) -> usize {
    let mut index = dollar + 2;
    while index < chars.len() {
        match chars[index] {
            '\\' => index += 2,
            '\'' => return index,
            _ => index += 1,
        }
    }
    chars.len() - 1
}

/// Whether the character at `index` begins a word, where a `#` begins a
/// comment.
fn starts_a_word(chars: &[char], index: usize) -> bool {
    index == 0
        || chars[index - 1].is_whitespace()
        || matches!(chars[index - 1], ';' | '&' | '|' | '(' | ')' | '`')
}

/// Whether `word` has no character the shell treats specially.
fn is_plain_word(word: &str) -> bool {
    !word.is_empty()
        && word
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || "_-./~+=:,@%".contains(character))
}

/// A plain word is written bare, as `shred` is; any other is single-quoted,
/// so `$'rm -rf ~/notes'` is one quoted argument, as `'rm -rf ~/notes'` is.
/// A quote inside it is written `'"'"'`, never with a backslash, which the
/// floor would read as a path separator.
fn push_spelled_word(text: &mut String, word: &str) {
    if is_plain_word(word) {
        text.push_str(word);
    } else {
        text.push('\'');
        text.push_str(&word.replace('\'', "'\"'\"'"));
        text.push('\'');
    }
}

fn is_root_target(path: &str) -> bool {
    let lowered = path.to_ascii_lowercase().replace('\\', "/");
    let trimmed = lowered.trim_end_matches('/');
    let mut chars = trimmed.chars();
    let drive = matches!(
        (chars.next(), chars.next(), chars.next()),
        (Some(letter), Some(':'), None) if letter.is_ascii_alphabetic()
    );
    drive
        || (trimmed.is_empty() && !lowered.is_empty())
        || matches!(trimmed, "~" | "$home" | "%userprofile%" | "%systemdrive%")
}

fn recursive_root_delete(model: &CanonicalCommandV1) -> bool {
    model.dialect == "powershell"
        && model.segments.iter().any(|segment| {
            segment.executable.as_deref() == Some("rm")
                && segment
                    .arguments
                    .iter()
                    .any(|argument| argument.starts_with('-') && argument.contains('r'))
                && segment
                    .arguments
                    .iter()
                    .any(|argument| !argument.starts_with('-') && is_root_target(argument))
        })
}

pub(crate) fn destructive(model: &CanonicalCommandV1, check: fn(&str) -> bool) -> bool {
    check(&model.normalized_text)
        || recursive_root_delete(model)
        || canonical_text(model).is_some_and(|text| check(&text))
        || ansi_c_spelled_text(model).is_some_and(|text| check(&text))
}

pub(crate) fn sensitive_exfiltration(
    model: &CanonicalCommandV1,
    sensitive: fn(&str) -> bool,
    exfiltration: fn(&str) -> bool,
) -> bool {
    let both = |text: &str| sensitive(text) && exfiltration(text);
    both(&model.normalized_text) || canonical_text(model).is_some_and(|text| both(&text))
}
