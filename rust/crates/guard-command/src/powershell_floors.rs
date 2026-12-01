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
/// of the plain one. A `$'` inside quotes
/// or after a backslash spells no such word and stays as written, and a
/// command without one is unchanged, so this adds no reading of plain text.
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
    let mut quote: Option<char> = None;
    let mut spelled = false;
    let mut index = 0;
    while index < chars.len() {
        let current = chars[index];
        let next = chars.get(index + 1).copied();
        match (quote, current) {
            (Some('\''), '\'') | (Some('"'), '"') => quote = None,
            (Some('"'), '\\') | (None, '\\') => {
                text.push(current);
                text.extend(next);
                index += 2;
                continue;
            }
            (Some(_), _) => {}
            (None, '\'' | '"') => quote = Some(current),
            (None, '$') if next == Some('$') => {
                text.push_str("$$");
                index += 2;
                continue;
            }
            (None, '$') if next == Some('\'') => {
                if let Some((word, close)) = crate::parser_segments::ansi_c_word(&chars, index) {
                    push_spelled_word(&mut text, &word);
                    spelled = true;
                    index = close + 1;
                    continue;
                }
            }
            (None, _) => {}
        }
        text.push(current);
        index += 1;
    }
    spelled.then_some(text)
}

/// A word with no character the shell treats specially is written bare, as
/// `shred` is; any other is single-quoted, so `$'rm -rf ~/notes'` is one
/// quoted argument, as `'rm -rf ~/notes'` is.
fn push_spelled_word(text: &mut String, word: &str) {
    let plain = !word.is_empty()
        && word.chars().all(|character| {
            character.is_ascii_alphanumeric() || "_-./~+=:,@%".contains(character)
        });
    if plain {
        text.push_str(word);
    } else {
        text.push('\'');
        text.push_str(&word.replace('\'', "'\\''"));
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
