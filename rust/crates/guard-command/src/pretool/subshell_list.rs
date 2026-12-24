//! A command list whose every element is a subshell group or a plain test:
//! `(cd web && ls); (cd api && ls)`, or `[ -d web ] && (cd web && echo web)`
//! repeated per directory, which is also what a loop over directories
//! unrolls to. `if [ -d web ]; then (cd web && ls); fi` reads as its test
//! followed by its group.
//!
//! A subshell runs its list in a child shell, so a `cd`, an assignment or an
//! option set inside it ends with the group. A `[ ... ]` or `test ...` check
//! sets nothing either. No element can therefore change how a later element
//! resolves: each one starts in the directory and environment the command
//! started in, exactly as it would on its own. The operators between them only
//! choose which elements run, and any subset of elements that are each safe on
//! their own is safe. So each element is decided by the ordinary proofs alone,
//! and the list is allowed when every element is.
//!
//! The ordinary chain proofs read a later relative `cd` against the directory
//! the earlier `cd` entered, which a closed subshell does not leave behind,
//! so they kept the second group's review.
//!
//! Only an allow is taken from this reading. Anything short of one keeps the
//! list's own decision, which stays bound to the submitted command.

use super::{CommandModelRequestV1, PreToolDecisionV1};

const MAX_COMMAND_BYTES: usize = 8192;
const MAX_ELEMENTS: usize = 32;

/// One element of the list: a subshell group's body, or a test command.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Element {
    Group(String),
    Test(String),
}

/// The elements of a list made only of subshell groups and test commands
/// joined by `;`, `&&`, `||` or a newline, with at least one group and at
/// least two elements. `None` for anything else.
pub(super) fn split(command: &str) -> Option<Vec<Element>> {
    let command = command.trim();
    if command.len() > MAX_COMMAND_BYTES
        || command.contains("<<")
        || command.contains("$'")
        || command.contains("$\"")
        || command.contains('`')
        || command
            .chars()
            .any(|c| c.is_control() && !matches!(c, '\n' | '\t'))
    {
        return None;
    }
    let chars: Vec<char> = command.chars().collect();
    let mut elements = Vec::new();
    let mut index = 0usize;
    loop {
        index = skip_whitespace(&chars, index);
        if let Some((test, body, end)) = if_clause(&chars, index) {
            elements.push(Element::Test(test));
            elements.push(Element::Group(body));
            index = end;
        } else if chars.get(index) == Some(&'(') {
            let close = group_close(&chars, index + 1)?;
            let body: String = chars[index + 1..close].iter().collect();
            let body = body.trim();
            if body.is_empty() {
                return None;
            }
            elements.push(Element::Group(body.to_owned()));
            index = close + 1;
        } else {
            let end = plain_end(&chars, index)?;
            let text: String = chars[index..end].iter().collect();
            let text = text.trim();
            if !test_command(text) {
                return None;
            }
            elements.push(Element::Test(text.to_owned()));
            index = end;
        }
        if elements.len() > MAX_ELEMENTS {
            return None;
        }
        index = skip_blanks(&chars, index);
        match chars.get(index) {
            None => break,
            Some(';' | '\n') => index += 1,
            Some('&') if chars.get(index + 1) == Some(&'&') => index += 2,
            Some('|') if chars.get(index + 1) == Some(&'|') => index += 2,
            Some(_) => return None,
        }
        // A trailing `;` or newline ends the list.
        if skip_whitespace(&chars, index) == chars.len()
            && matches!(chars.get(index - 1), Some(';' | '\n'))
        {
            break;
        }
    }
    let groups = elements
        .iter()
        .filter(|element| matches!(element, Element::Group(_)))
        .count();
    (groups > 0 && elements.len() >= 2).then_some(elements)
}

/// An `if TEST; then (GROUP); fi` clause starting at `start`: its test, its
/// group's body and the index after `fi`. It runs the group only when the
/// test passes, like `TEST && (GROUP)`; the two differ only in exit status,
/// which chooses among later elements that are each safe on their own.
fn if_clause(chars: &[char], start: usize) -> Option<(String, String, usize)> {
    let index = keyword(chars, start, "if")?;
    let index = skip_blanks(chars, index);
    let end = plain_end(chars, index)?;
    let test: String = chars[index..end].iter().collect();
    let test = test.trim().to_owned();
    if !test_command(&test) || !matches!(chars.get(end), Some(';' | '\n')) {
        return None;
    }
    let index = keyword(chars, skip_whitespace(chars, end + 1), "then")?;
    let index = skip_whitespace(chars, index);
    if chars.get(index) != Some(&'(') {
        return None;
    }
    let close = group_close(chars, index + 1)?;
    let body: String = chars[index + 1..close].iter().collect();
    let body = body.trim().to_owned();
    let index = skip_blanks(chars, close + 1);
    if body.is_empty() || !matches!(chars.get(index), Some(';' | '\n')) {
        return None;
    }
    let index = keyword(chars, skip_whitespace(chars, index + 1), "fi")?;
    Some((test, body, index))
}

/// The index after `word` at `start` when it stands as a whole reserved word.
fn keyword(chars: &[char], start: usize, word: &str) -> Option<usize> {
    let end = start + word.chars().count();
    let matches = chars.get(start..end)?.iter().copied().eq(word.chars());
    let delimited = chars
        .get(end)
        .is_none_or(|c| c.is_whitespace() || matches!(c, ';' | '&' | '|'));
    (matches && delimited).then_some(end)
}

fn skip_blanks(chars: &[char], mut index: usize) -> usize {
    while matches!(chars.get(index), Some(' ' | '\t')) {
        index += 1;
    }
    index
}

fn skip_whitespace(chars: &[char], mut index: usize) -> usize {
    while chars.get(index).is_some_and(|c| c.is_whitespace()) {
        index += 1;
    }
    index
}

/// The index of the `)` closing a group whose body starts at `start`. The body
/// may hold no other unquoted parenthesis, escape or expansion the shell could
/// read as a nested construct.
pub(super) fn group_close(chars: &[char], start: usize) -> Option<usize> {
    let mut single = false;
    let mut double = false;
    for (offset, &c) in chars[start..].iter().enumerate() {
        if single {
            single = c != '\'';
            continue;
        }
        let opens_substitution = c == '$' && chars.get(start + offset + 1) == Some(&'(');
        if double {
            match c {
                '"' => double = false,
                '\\' => return None,
                _ if opens_substitution => return None,
                _ => {}
            }
            continue;
        }
        match c {
            '\'' => single = true,
            '"' => double = true,
            '\\' | '(' => return None,
            _ if opens_substitution => return None,
            ')' => return Some(start + offset),
            _ => {}
        }
    }
    None
}

/// Where a plain element ends: at the next unquoted `;`, newline, `&&` or
/// `||`, or the end of the text.
fn plain_end(chars: &[char], start: usize) -> Option<usize> {
    let mut single = false;
    let mut double = false;
    let mut index = start;
    while let Some(&c) = chars.get(index) {
        if single {
            single = c != '\'';
        } else if double {
            double = c != '"';
        } else {
            match c {
                '\'' => single = true,
                '"' => double = true,
                ';' | '\n' => return Some(index),
                '&' | '|' if chars.get(index + 1) == Some(&c) => return Some(index),
                _ => {}
            }
        }
        index += 1;
    }
    (!single && !double).then_some(index)
}

/// A `[ ... ]` or `test ...` command of plain words: nothing the shell would
/// expand, redirect, pipe, background or group.
fn test_command(text: &str) -> bool {
    let words: Vec<&str> = text.split_whitespace().collect();
    let shaped = matches!(words.as_slice(), ["[", .., "]"] | ["test", _, ..]);
    shaped
        && !text.chars().any(|c| {
            matches!(
                c,
                '$' | '`' | '\\' | '<' | '>' | '|' | '&' | ';' | '(' | ')' | '{' | '}' | '\n'
            )
        })
}

/// The list's decision read element by element, when every element is
/// allowed on its own.
pub(super) fn decision(
    request: &CommandModelRequestV1,
    home_dir: Option<&str>,
    cwd: Option<&str>,
    deadline: Option<std::time::Instant>,
    execution_environment: Option<&guard_contracts::GuardExecutionEnvironmentV1>,
    guard_home: Option<&str>,
    round: usize,
) -> Option<PreToolDecisionV1> {
    if round + 1 >= super::MAX_REWRITE_ROUNDS {
        return None;
    }
    let elements = split(&request.command)?;
    let mut combined: Option<PreToolDecisionV1> = None;
    for element in elements {
        // A test is plain words with no redirection (`test_command`), so it
        // creates nothing; the creation screen does not know `[` by name.
        let (command, is_test) = match element {
            Element::Group(body) => (body, false),
            Element::Test(text) => (text, true),
        };
        let decided = super::evaluate_rewritten(
            &CommandModelRequestV1 {
                command,
                ..request.clone()
            },
            home_dir,
            cwd,
            deadline,
            execution_environment,
            guard_home,
            round + 1,
        )
        .ok()?;
        // An element that may create an entry could plant what a later
        // element reads, such as a link to a key, and each element's proof
        // only saw the tree as it is now. Only elements that create nothing
        // are read on their own.
        if decided.minimum_action != "allow"
            || !(is_test || super::search::command_creates_nothing(&decided.command_model))
        {
            return None;
        }
        // Extension controls read the decision's model, so every element's
        // commands ride along: a rule written for one of them must see it.
        match combined.as_mut() {
            None => combined = Some(decided),
            Some(first) => first
                .command_model
                .segments
                .extend(decided.command_model.segments),
        }
    }
    combined
}

#[cfg(test)]
#[path = "subshell_list_tests.rs"]
mod tests;
