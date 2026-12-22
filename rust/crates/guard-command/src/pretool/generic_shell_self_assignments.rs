//! Bounded inspection-only projection of shell assignment references.

use std::collections::{hash_map::Entry, HashMap, HashSet};

use super::nested::{is_assignment, NESTING_DEPTH};

fn identifier_start(c: u8) -> bool {
    c.is_ascii_alphabetic() || c == b'_'
}

fn identifier_continue(c: u8) -> bool {
    identifier_start(c) || c.is_ascii_digit()
}

/// Conservative projection for references used by a potential opener, not shell evaluation.
/// Only the bindings those references depend on are in scope. Assignments used by other policy
/// screens (such as inherited environment variables and literal-shell rewrites) stay with them.
pub(super) fn with_assignments_expanded(
    command: &str,
    commands: &[Vec<String>],
    inputs: &[&str],
) -> Result<Option<String>, ()> {
    if !inputs.iter().any(|word| word.contains('$')) {
        return Ok(None);
    }
    if command.len() > crate::MAX_COMMAND_BYTES {
        return Err(());
    }
    let mut active: HashSet<String> = inputs
        .iter()
        .flat_map(|word| references(word).map(|r| r.name.to_owned()))
        .collect();
    if active.is_empty() {
        return Ok(None);
    }
    let mut values: HashMap<&str, Option<String>> = HashMap::new();
    for words in commands {
        for (name, value) in bindings(words) {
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
    // Walk only referenced definitions, and visit each name once. Reject disagreement in a
    // relevant binding, but do not let an unrelated assignment derail the screen.
    let mut pending: Vec<String> = active.iter().cloned().collect();
    while let Some(name) = pending.pop() {
        let Some(value) = values.get(name.as_str()) else {
            continue;
        };
        for next in references(value.as_deref().ok_or(())?).map(|reference| reference.name) {
            if active.insert(next.to_owned()) {
                pending.push(next.to_owned());
            }
        }
    }
    values.retain(|name, _| active.contains(*name));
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

fn bindings(words: &[String]) -> impl Iterator<Item = (&str, &str)> {
    let (declaration, words) = match words.split_first() {
        Some((first, rest))
            if matches!(
                first.as_str(),
                "export" | "readonly" | "declare" | "typeset" | "local"
            ) =>
        {
            (true, rest)
        }
        _ => (false, words),
    };
    words
        .iter()
        .skip_while(move |word| declaration && word.starts_with('-'))
        .take_while(|word| is_assignment(word))
        .filter_map(|word| word.split_once('='))
}

struct Reference<'a> {
    at: usize,
    after: usize,
    name: &'a str,
}

fn references(text: &str) -> impl Iterator<Item = Reference<'_>> {
    let mut scan = 0;
    std::iter::from_fn(move || {
        while let Some(at) = text[scan..].find('$').map(|at| scan + at) {
            let braced = text.as_bytes().get(at + 1) == Some(&b'{');
            let start = at + 1 + usize::from(braced);
            let first = text.as_bytes().get(start).copied()?;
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
            scan = end + usize::from(braced);
            return Some(Reference {
                at,
                after: scan,
                name: &text[start..end],
            });
        }
        None
    })
}

fn expand_round(text: &str, values: &HashMap<&str, Option<String>>) -> Result<Option<String>, ()> {
    let mut output = String::new();
    let mut copied = 0;
    for reference in references(text) {
        let Some(value) = values.get(reference.name) else {
            continue;
        };
        append_bounded(&mut output, &text[copied..reference.at])?;
        append_bounded(&mut output, value.as_deref().ok_or(())?)?;
        copied = reference.after;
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
