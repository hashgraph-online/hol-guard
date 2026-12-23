//! Bounded inspection-only projection of shell assignment references.

use std::collections::{hash_map::Entry, HashMap};

use super::nested::NESTING_DEPTH;

/// Words that declare a binding or hand one to the program they run, so the words after them
/// may be assignments. A segment that runs any other program stops at its program word, so an
/// ordinary command's arguments are never read as bindings.
const CARRIERS: &[&str] = &[
    "declare", "env", "export", "local", "readonly", "sudo", "typeset",
];

/// `env` options whose value is the next word: data the carrier reads, not a binding.
const ENV_VALUE_OPTIONS: &[&str] = &[
    "-C",
    "-S",
    "-u",
    "--argv0",
    "--chdir",
    "--split-string",
    "--unset",
];

/// `sudo` options whose value is the next word.
const SUDO_VALUE_OPTIONS: &[&str] = &[
    "-C",
    "-D",
    "-R",
    "-T",
    "-U",
    "-g",
    "-h",
    "-p",
    "-r",
    "-t",
    "-u",
    "--chdir",
    "--chroot",
    "--close-from",
    "--command-timeout",
    "--group",
    "--host",
    "--other-user",
    "--prompt",
    "--role",
    "--type",
    "--user",
];

fn identifier_start(c: u8) -> bool {
    c.is_ascii_alphabetic() || c == b'_'
}

fn identifier_continue(c: u8) -> bool {
    identifier_start(c) || c.is_ascii_digit()
}

/// The name and value of a word that binds a shell variable, or `None` for any other word.
fn assignment(word: &str) -> Option<(&str, &str)> {
    let (name, value) = word.split_once('=')?;
    if !name
        .as_bytes()
        .first()
        .copied()
        .is_some_and(identifier_start)
        || !name.bytes().all(identifier_continue)
    {
        return None;
    }
    Some((name, value))
}

fn carrier_takes_value(carrier: &str, word: &str) -> bool {
    match carrier {
        "env" => ENV_VALUE_OPTIONS.contains(&word),
        "sudo" => SUDO_VALUE_OPTIONS.contains(&word),
        _ => false,
    }
}

/// Conservative projection for simple assignment references, not shell evaluation. Scan each
/// round once and cap its output before allocation; repeated, circular and conflicting bindings
/// cannot turn an incomplete projection into a clear result.
pub(super) fn with_assignments_expanded(
    command: &str,
    commands: &[Vec<String>],
) -> Result<Option<String>, ()> {
    if !command.contains('$') {
        return Ok(None);
    }
    let mut values: HashMap<&str, Option<String>> = HashMap::new();
    for words in commands {
        // The carrier a segment has reached, while its words may still be assignments.
        let mut carrier: Option<String> = None;
        // Whether the next word is the value of the carrier option just read.
        let mut option_value = false;
        for word in words {
            if option_value {
                option_value = false;
                continue;
            }
            if let Some((name, value)) = assignment(word) {
                if command.len() > crate::MAX_COMMAND_BYTES {
                    return Err(());
                }
                let value = value.replace(['\'', '"'], "");
                match values.entry(name) {
                    Entry::Vacant(entry) => {
                        entry.insert(Some(value));
                    }
                    Entry::Occupied(mut entry) if entry.get().as_ref() != Some(&value) => {
                        entry.insert(None);
                    }
                    Entry::Occupied(_) => {}
                }
                continue;
            }
            let program = super::program_name(word);
            if CARRIERS.contains(&program.as_str()) {
                carrier = Some(program);
                continue;
            }
            match carrier.as_deref() {
                Some(carrier) if word.starts_with('-') => {
                    option_value = carrier_takes_value(carrier, word);
                }
                _ => break,
            }
        }
    }
    if values.is_empty() {
        return Ok(None);
    }
    let mut text = command.to_owned();
    for _ in 0..NESTING_DEPTH {
        let Some(next) = expand_round(&text, &values)? else {
            return Ok((text != command).then_some(text));
        };
        if next == text {
            return Err(());
        }
        text = next;
    }
    // The last allowed round may have fully resolved the text.
    match expand_round(&text, &values)? {
        None => Ok(Some(text)),
        Some(_) => Err(()),
    }
}

fn expand_round(text: &str, values: &HashMap<&str, Option<String>>) -> Result<Option<String>, ()> {
    let mut output = String::new();
    let mut copied = 0;
    let mut scan = 0;
    while let Some(at) = text[scan..].find('$').map(|at| scan + at) {
        let braced = text.as_bytes().get(at + 1) == Some(&b'{');
        let start = at + 1 + usize::from(braced);
        let Some(first) = text.as_bytes().get(start).copied() else {
            break;
        };
        scan = start;
        if !identifier_start(first) {
            continue;
        }
        let end = start
            + text.as_bytes()[start..]
                .iter()
                .take_while(|byte| identifier_continue(**byte))
                .count();
        scan = end;
        if braced && text.as_bytes().get(end) != Some(&b'}') {
            continue;
        }
        let Some(value) = values.get(&text[start..end]) else {
            continue;
        };
        let value = value.as_deref().ok_or(())?;
        append_bounded(&mut output, &text[copied..at])?;
        append_bounded(&mut output, value)?;
        copied = end + usize::from(braced);
        scan = copied;
    }
    if copied == 0 {
        return Ok(None);
    }
    append_bounded(&mut output, &text[copied..])?;
    Ok(Some(output))
}

fn append_bounded(output: &mut String, part: &str) -> Result<(), ()> {
    if part.len() > crate::MAX_COMMAND_BYTES - output.len() {
        return Err(());
    }
    output.push_str(part);
    Ok(())
}
