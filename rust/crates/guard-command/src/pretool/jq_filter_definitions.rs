//! The `def`s of a jq filter, inlined where they are used so the grammar
//! reads one plain program.
//!
//! `def internal: .login == "bot"; map(select(internal | not))` and
//! `. as $all | def count(rows): rows | length; {n: count($all)}`: each
//! definition stands at the start of the filter or right after a `|`, never
//! names itself, and is an admitted filter on its own, with every variable it
//! reads bound inside it. A use is replaced by the body in parentheses, which
//! is what jq runs for it. A parameter is a filter jq runs where the body
//! uses it, with the body's input, so each use of a parameter is replaced by
//! the argument in parentheses. A body that takes parameters reads no
//! variable at all: nothing in it can bind a name an argument uses.

use super::super::{
    interpolation_end, pipeline, split_marker, string_end, valid_characters, variable_name,
    variables_bound,
};
use super::{identifier_byte, keyword, nesting_bounded, top_level, KEYWORDS, MAX_PROGRAM};

/// How many uses of a definition one filter may expand. Each use expands
/// its arguments even where the body discards them, so the output-size limit
/// alone does not bound the work: definitions that each pass the one before
/// to a helper that drops it would double the steps at every level.
const MAX_EXPANSIONS: usize = 1024;

std::thread_local! {
    static EXPANSIONS_LEFT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Spends one expansion, or reports that the filter has used them all.
fn spend_expansion() -> Option<()> {
    EXPANSIONS_LEFT.with(|left| {
        let remaining = left.get().checked_sub(1)?;
        left.set(remaining);
        Some(())
    })
}

/// A `def` already read: its name, its parameters, its body as written, and
/// how many earlier definitions its body sees. An argument bound to a
/// parameter is one too, with its text already inlined and no scope.
struct Definition<'a> {
    name: &'a str,
    parameters: Vec<&'a str>,
    body: String,
    scope: usize,
}

impl<'a> Definition<'a> {
    fn bound(name: &'a str, body: String) -> Self {
        let parameters = Vec::new();
        Definition {
            name,
            parameters,
            body,
            scope: 0,
        }
    }
}

/// The filter with every definition inlined, or `None` when a definition is
/// one this grammar does not read.
pub(super) fn inline_definitions(text: &str) -> Option<String> {
    if !nesting_bounded(text) {
        return None;
    }
    EXPANSIONS_LEFT.with(|left| left.set(MAX_EXPANSIONS));
    let inlined = inline_all(text);
    EXPANSIONS_LEFT.with(|left| left.set(0));
    inlined
}

fn inline_all(text: &str) -> Option<String> {
    let mut definitions: Vec<Definition<'_>> = Vec::new();
    let mut output = String::new();
    let mut rest = text;
    while let Some(at) = next_definition(rest)? {
        // `A | def f: …; B` runs the definition's scope after the pipe.
        let before = rest[..at].trim_end();
        if !(before.is_empty() || before.ends_with('|')) {
            return None;
        }
        let visible: Vec<&Definition<'_>> = definitions.iter().collect();
        output.push_str(&substitute(before, &visible)?);
        output.push(' ');
        let (definition, after) = definition(&rest[at + "def".len()..], &visible)?;
        definitions.push(definition);
        rest = after;
    }
    let program = rest.trim();
    if program.is_empty() {
        return None;
    }
    let visible: Vec<&Definition<'_>> = definitions.iter().collect();
    output.push_str(&substitute(program, &visible)?);
    (output.len() <= MAX_PROGRAM).then(|| output.trim().to_owned())
}

/// Where the first `def` outside brackets, strings and blocks starts.
fn next_definition(text: &str) -> Option<Option<usize>> {
    let bytes = text.as_bytes();
    let mut found = None;
    let closed = top_level(text, |index| {
        if found.is_none() && keyword(bytes, index, "def") {
            found = Some(index);
        }
        true
    });
    closed.then_some(found)
}

/// Reads `NAME: BODY;` or `NAME(P; Q): BODY;` from `text`, the words after a
/// `def`, and returns it with the text after its `;`.
fn definition<'a>(text: &'a str, earlier: &[&Definition<'a>]) -> Option<(Definition<'a>, &'a str)> {
    let (header, after) = text.split_once(':')?;
    let header = header.trim();
    let (name, parameters) = match header.split_once('(') {
        Some((name, list)) => {
            let list = list.strip_suffix(')')?;
            let parameters: Vec<&str> = list.split(';').map(str::trim).collect();
            (name.trim(), parameters)
        }
        None => (header, Vec::new()),
    };
    let usable = |word: &str| variable_name(word) && !KEYWORDS.contains(&word);
    if !usable(name)
        || !parameters.iter().all(|parameter| {
            usable(parameter)
                && *parameter != name
                && !earlier
                    .iter()
                    .any(|definition| definition.name == *parameter)
        })
        || (1..parameters.len()).any(|at| parameters[..at].contains(&parameters[at]))
    {
        return None;
    }
    let body = *split_marker(after, b";")?.first()?;
    let rest = after[after.find(body)? + body.len()..]
        .trim_start()
        .strip_prefix(';')?;
    if body.is_empty() || names_word(body, name) {
        return None;
    }
    if !parameters.is_empty() && body.contains('$') {
        return None;
    }
    // The body as one filter, each parameter standing for the input.
    let input: Vec<Definition<'_>> = parameters
        .iter()
        .map(|&name| Definition::bound(name, "(.)".to_owned()))
        .collect();
    let mut visible = earlier.to_vec();
    visible.extend(&input);
    let admitted = substitute(body, &visible)?;
    if admitted.len() > MAX_PROGRAM
        || !nesting_bounded(&admitted)
        || !valid_characters(&admitted)
        || !variables_bound(&admitted)
        || !pipeline(&admitted)
    {
        return None;
    }
    let definition = Definition {
        name,
        parameters,
        body: body.to_owned(),
        scope: earlier.len(),
    };
    Some((definition, rest))
}

/// Whether `text` uses `word` as a filter: as a call anywhere in its code,
/// string interpolations included. Field names, variables, object keys and
/// plain string text are not uses.
fn names_word(text: &str, word: &str) -> bool {
    let marker = Definition::bound(word, String::new());
    substitute(text, &[&marker]).is_none_or(|replaced| replaced != text)
}

/// `text` with every use of a defined name replaced by its body. A name read
/// as a field (`.name`), a variable, a format or an object key is not a use.
/// A call whose arity no definition of that name takes refuses the filter, as
/// does output past [`MAX_PROGRAM`], so definitions that each use the one
/// before twice cannot double their way to an unbounded program.
fn substitute(text: &str, definitions: &[&Definition<'_>]) -> Option<String> {
    if definitions.is_empty() {
        return Some(text.to_owned());
    }
    let bytes = text.as_bytes();
    let mut output = String::with_capacity(text.len());
    let mut index = 0;
    while index < bytes.len() {
        let byte = bytes[index];
        if byte == b'"' {
            index = substitute_string(text, index, definitions, &mut output)?;
        } else if (byte.is_ascii_alphabetic() || byte == b'_')
            && !index.checked_sub(1).is_some_and(|at| {
                identifier_byte(bytes[at]) || matches!(bytes[at], b'.' | b'$' | b'@')
            })
        {
            index = substitute_word(text, index, definitions, &mut output)?;
        } else {
            output.push(char::from(byte));
            index += 1;
        }
        if output.len() > MAX_PROGRAM {
            return None;
        }
    }
    Some(output)
}

/// Copies the word starting at `start`, or the call it opens, into `output`,
/// and returns the index just past it.
fn substitute_word(
    text: &str,
    start: usize,
    definitions: &[&Definition<'_>],
    output: &mut String,
) -> Option<usize> {
    let end = text[start..]
        .find(|value: char| !(value.is_ascii_alphanumeric() || value == '_'))
        .map_or(text.len(), |offset| start + offset);
    let word = &text[start..end];
    let spaced = text[end..].trim_start();
    let named = definitions.iter().any(|definition| definition.name == word);
    if !named || spaced.starts_with(':') {
        output.push_str(word);
        return Some(end);
    }
    let (arguments, next) = if spaced.starts_with('(') {
        let open = text.len() - spaced.len();
        let close = super::closing(text.as_bytes(), open)?;
        (split_marker(&text[open + 1..close], b";")?, close + 1)
    } else {
        (Vec::new(), end)
    };
    let definition = definitions.iter().rev().find(|definition| {
        definition.name == word && definition.parameters.len() == arguments.len()
    })?;
    spend_expansion()?;
    let mut bound = Vec::with_capacity(arguments.len());
    for (&name, argument) in definition.parameters.iter().zip(arguments) {
        let argument = argument.trim();
        if argument.is_empty() {
            return None;
        }
        let argument = format!("({})", substitute(argument, definitions)?);
        bound.push(Definition::bound(name, argument));
    }
    // The body sees the definitions before it, and its parameters over them.
    let mut visible = definitions.get(..definition.scope)?.to_vec();
    visible.extend(&bound);
    output.push('(');
    output.push_str(&substitute(&definition.body, &visible)?);
    output.push(')');
    Some(next)
}

/// Copies the string starting at `start` into `output`, substituting inside
/// each interpolation, and returns the index just past its closing quote.
fn substitute_string(
    text: &str,
    start: usize,
    definitions: &[&Definition<'_>],
    output: &mut String,
) -> Option<usize> {
    let bytes = text.as_bytes();
    let end = string_end(bytes, start)?;
    let mut copied = start;
    let mut index = start + 1;
    while index < end {
        if bytes[index] == b'\\' && bytes.get(index + 1) == Some(&b'(') {
            let close = interpolation_end(bytes, index + 1)?;
            output.push_str(&text[copied..index + 2]);
            output.push_str(&substitute(&text[index + 2..close], definitions)?);
            if output.len() > MAX_PROGRAM {
                return None;
            }
            copied = close;
            index = close + 1;
        } else {
            index += if bytes[index] == b'\\' { 2 } else { 1 };
        }
    }
    output.push_str(&text[copied..=end]);
    Some(end + 1)
}

#[cfg(test)]
#[path = "jq_filter_definitions_tests.rs"]
mod tests;
