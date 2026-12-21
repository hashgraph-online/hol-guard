//! Bounded inspection-only projection of shell assignment references.

use std::collections::{hash_map::Entry, HashMap};

use super::nested::NESTING_DEPTH;

fn identifier_start(c: u8) -> bool {
    c.is_ascii_alphabetic() || c == b'_'
}

fn identifier_continue(c: u8) -> bool {
    identifier_start(c) || c.is_ascii_digit()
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
        let mut words = words.as_slice();
        if words.first().is_some_and(|word| word == "export") {
            words = &words[1..];
        }
        for word in words {
            let Some((name, value)) = word.split_once('=') else {
                break;
            };
            if !name
                .as_bytes()
                .first()
                .copied()
                .is_some_and(identifier_start)
                || !name.bytes().all(identifier_continue)
            {
                break;
            }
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
