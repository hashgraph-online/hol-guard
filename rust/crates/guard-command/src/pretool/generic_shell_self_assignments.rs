//! Bounded inspection-only projection of shell assignment references.

use std::collections::{hash_map::Entry, HashMap, HashSet};

use super::nested::{is_assignment, ENV_VALUE_OPTIONS, NESTING_DEPTH};
use super::nested::{nested_command, runs_interpreter};
use super::{opener, operands, program_name, LAUNCHERS, OPENERS, PREFIXES};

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
) -> Result<Option<Vec<Vec<String>>>, ()> {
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
            let value = value.to_owned();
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
    // Substitute into a copy of each decoded word, never into the shell source.
    // Operators and quotes in a value remain data at this layer. Only the separate
    // nested-command reader may interpret a word explicitly selected as shell code.
    let mut changed = false;
    let mut bytes = 0usize;
    let mut expanded = Vec::with_capacity(commands.len());
    for words in commands {
        let mut segment = Vec::with_capacity(words.len());
        for word in words {
            let projected = project_word(word, &values)?;
            changed |= projected.is_some();
            let word = projected.unwrap_or_else(|| word.clone());
            bytes = bytes.saturating_add(word.len()).saturating_add(1);
            if bytes > crate::MAX_COMMAND_BYTES {
                return Err(());
            }
            segment.push(word);
        }
        expanded.push(segment);
    }
    Ok(changed.then_some(expanded))
}

fn project_word(word: &str, values: &HashMap<&str, Option<String>>) -> Result<Option<String>, ()> {
    let mut text = word.to_owned();
    for _ in 0..NESTING_DEPTH {
        let Some(next) = expand_round(&text, values)? else {
            return Ok((text != word).then_some(text));
        };
        if next == text {
            return Err(());
        }
        text = next;
    }
    match expand_round(&text, values)? {
        None => Ok(Some(text)),
        Some(_) => Err(()),
    }
}

fn bindings(words: &[String]) -> Vec<(&str, &str)> {
    let mut bindings = Vec::new();
    let mut words = words.iter().peekable();
    while let Some(word) = words.next_if(|word| is_assignment(word)) {
        bindings.extend(word.split_once('='));
    }
    let first = loop {
        let Some(word) = words.next() else {
            return bindings;
        };
        let name = program_name(word);
        if name == "env" || !PREFIXES.contains(&name.as_str()) {
            break name;
        }
    };
    if matches!(
        first.as_str(),
        "export" | "readonly" | "declare" | "typeset" | "local"
    ) {
        // A bare declaration operand does not end the declaration.
        bindings.extend(
            words
                .filter(|word| is_assignment(word))
                .filter_map(|word| word.split_once('=')),
        );
    } else if first == "env" {
        let mut options = true;
        while let Some(word) = words.next() {
            if options && word == "--" {
                options = false;
            } else if options && ENV_VALUE_OPTIONS.contains(&word.as_str()) {
                words.next();
            } else if is_assignment(word) {
                bindings.extend(word.split_once('='));
            } else if !options
                || !word.starts_with('-')
                || word.starts_with("-S")
                || word == "--split-string"
                || word.starts_with("--split-string=")
            {
                break;
            }
        }
    }
    bindings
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
        let value = value.as_deref().ok_or(())?;
        if value.chars().any(char::is_whitespace) {
            return Err(());
        }
        append_bounded(&mut output, value)?;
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

/// An opener can use a projected executable or destination. A known inline interpreter can
/// use projected code or arguments. A command that only receives ordinary data does not make
/// the Guard-surface screen responsible for all shell expansions in the surrounding script.
pub(super) fn projection_inputs(commands: &[Vec<String>]) -> Vec<&str> {
    let mut inputs = Vec::new();
    let mut reads_input = false;
    for words in commands {
        let start = words.iter().take_while(|word| is_assignment(word)).count();
        let execution = &words[start..];
        let Some(program) = execution.first() else {
            continue;
        };
        let name = program_name(program);
        let first_program = execution
            .iter()
            .enumerate()
            .find(|(_, word)| {
                !PREFIXES.contains(&program_name(word).as_str()) && !is_assignment(word)
            })
            .map(|(index, word)| (index, program_name(word)));
        let launched = first_program
            .as_ref()
            .is_some_and(|(_, name)| LAUNCHERS.contains(&name.as_str()));
        reads_input |= first_program.as_ref().is_some_and(|(index, name)| {
            matches!(name.as_str(), "xargs" | "parallel")
                && execution[index + 1..].iter().any(|word| {
                    OPENERS.contains(&program_name(word).as_str()) || word.contains('$')
                })
        });
        if let Some(opener) = opener(execution) {
            inputs.extend(operands(&opener, execution).map(String::as_str));
        } else if program.contains('$')
            || PREFIXES.contains(&name.as_str())
            || launched
            || runs_interpreter(execution)
            || nested_command(execution).is_some()
        {
            inputs.extend(
                execution
                    .iter()
                    .filter(|word| !is_assignment(word))
                    .map(String::as_str),
            );
        }
    }
    if reads_input {
        // A pipeline producer can put an expanded destination in the launcher’s stdin.
        inputs.extend(commands.iter().flat_map(|words| {
            words
                .iter()
                .skip_while(|word| is_assignment(word))
                .map(String::as_str)
        }));
    }
    inputs
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| (*value).to_owned()).collect()
    }

    #[test]
    fn declaration_operands_keep_all_structurally_known_bindings() {
        for builtin in ["export", "readonly", "declare", "typeset", "local"] {
            let line = words(&[builtin, "UNUSED", "URL=blue", "SECOND=green"]);
            assert_eq!(bindings(&line), [("URL", "blue"), ("SECOND", "green")]);
        }
        let line = words(&["printf", "UNUSED", "URL=blue"]);
        assert!(bindings(&line).is_empty());
    }

    #[test]
    fn environment_bindings_stop_before_utility_arguments() {
        let line = words(&[
            "command",
            "env",
            "-u",
            "LABEL",
            "URL=blue",
            "printf",
            "DATA=green",
        ]);
        assert_eq!(bindings(&line), [("URL", "blue")]);
    }

    #[test]
    fn projection_does_not_turn_query_data_into_shell_segments() {
        let value = "https://example.test/?scope=alpha&order=beta";
        let assignment = format!("URL={value}");
        let commands = vec![words(&[&assignment]), words(&["open", "$URL"])];
        let projected = with_assignments_expanded("URL=value; open $URL", &commands, &["$URL"])
            .unwrap()
            .unwrap();
        assert_eq!(projected.len(), commands.len());
        assert_eq!(projected[1], words(&["open", value]));
    }

    #[test]
    fn launcher_path_variables_keep_producer_references() {
        for name in ["xargs", "parallel"] {
            let commands = vec![
                words(&["printf", "%s", "$VALUE"]),
                words(&[name, "/usr/bin/$PROGRAM"]),
            ];
            assert!(projection_inputs(&commands).contains(&"$VALUE"));
        }
    }
}
