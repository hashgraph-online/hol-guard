//! `for` loops and `if` tests that the Windows workspace planner reads as the
//! plain command lists they stand for.
//!
//! An AppContainer has no shell to run a loop or a test, so a loop over a few
//! literal words is written out once per word, and an `if` whose test names
//! an entry of the workspace is answered when the list is planned. What comes
//! out is ordinary text for the planner to read, so every step it holds is
//! held to the same checks it would be if the agent had typed it.
//!
//! Nothing here expands a word the shell would: a glob, a command
//! substitution, another variable, a quote or an escape keeps the command's
//! review.
use std::path::Path;

/// The most words a loop may walk.
const MAX_WORDS: usize = 8;

/// Text the readers below leave alone: a comment, a second line, a heredoc, a
/// backtick or `$(...)` substitution, and the quotes and escapes whose
/// meaning a plain substitution would change.
fn simple(text: &str) -> bool {
    !text.contains(['#', '\n', '\r', '`', '\'', '\\'])
        && !text.contains("<<")
        && !text.contains("$(")
}

/// A literal path word: plain characters, relative, never an option and never
/// a step up out of the directory it names.
fn literal(word: &str) -> bool {
    !word.is_empty()
        && !word.starts_with(['-', '/'])
        && word
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-/".contains(&byte))
        && word.split('/').all(|part| part != "..")
}

fn variable(name: &str) -> bool {
    name.chars()
        .next()
        .is_some_and(|first| first.is_ascii_alphabetic() || first == '_')
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// `text` without the keyword that ends a compound command, and the `;` before
/// it, or `None` when it does not end that way.
fn without_closing<'a>(text: &'a str, keyword: &str) -> Option<&'a str> {
    let head = text.trim_end().strip_suffix(keyword)?;
    head.ends_with([' ', '\t', ';'])
        .then(|| head.trim_end().strip_suffix(';'))
        .flatten()
        .map(str::trim)
}

/// The text after `keyword` when a space, a tab or `(` follows it.
fn after_keyword<'a>(text: &'a str, keyword: &str) -> Option<&'a str> {
    let rest = text.strip_prefix(keyword)?;
    rest.starts_with([' ', '\t', '(']).then_some(rest)
}

/// `body` with each reference to `name` replaced by `value`. A reference to
/// any other variable, or any other `$`, is not read.
fn substitute(body: &str, name: &str, value: &str) -> Option<String> {
    // A quote pair around nothing but the reference only keeps the value in
    // one word, which a plain value already is.
    let body = body
        .replace(&format!("\"${name}\""), value)
        .replace(&format!("\"${{{name}}}\""), value);
    let mut text = String::new();
    let mut characters = body.chars().peekable();
    while let Some(character) = characters.next() {
        if character != '$' {
            text.push(character);
            continue;
        }
        let mut found = String::new();
        if characters.peek() == Some(&'{') {
            characters.next();
            loop {
                match characters.next()? {
                    '}' => break,
                    next => found.push(next),
                }
            }
        } else {
            while let Some(next) = characters.peek().copied() {
                if !(next.is_ascii_alphanumeric() || next == '_') {
                    break;
                }
                found.push(next);
                characters.next();
            }
        }
        if found != name {
            return None;
        }
        text.push_str(value);
    }
    Some(text)
}

/// `for NAME in W1 W2 ...; do BODY; done` as `BODY` once for each word, joined
/// by `;`, with the word in place of the variable.
///
/// The shell runs the body once per word in order, whatever each run
/// returned, and ends with the last status, which is what the joined text does
/// too. Each word is a literal path word, and the body names no variable but
/// the loop's own.
pub(super) fn for_loop(command: &str) -> Option<String> {
    let text = command.trim();
    if !simple(text) {
        return None;
    }
    let rest = text.strip_prefix("for")?.strip_prefix([' ', '\t'])?;
    let (header, after) = rest.split_once(';')?;
    let mut parts = header.split_whitespace();
    let name = parts.next().filter(|name| variable(name))?;
    if parts.next()? != "in" {
        return None;
    }
    let words: Vec<&str> = parts.collect();
    if words.is_empty() || words.len() > MAX_WORDS || !words.iter().all(|word| literal(word)) {
        return None;
    }
    let body = after_keyword(after.trim_start(), "do")?;
    let body = without_closing(body, "done")?;
    if body.is_empty() {
        return None;
    }
    let runs = words
        .iter()
        .map(|word| substitute(body, name, word))
        .collect::<Option<Vec<_>>>()?;
    // ` ; ` and not `; `: a body that ends in `)` would otherwise touch the
    // `;`, and the lexer reads `);` as one operator no list reader knows.
    Some(runs.join(" ; "))
}

/// `if [ -d PATH ]; then BODY; fi` (or `-f`) as `BODY` when the test holds in
/// `workspace` now.
///
/// The test is the whole command's first step, so nothing earlier in the list
/// can change what it finds. The entry must be a literal path that resolves
/// inside the workspace; a test that fails, or one that names a path outside
/// it, leaves the command in review.
pub(super) fn branch(command: &str, workspace: &Path) -> Option<String> {
    let text = command.trim();
    if !simple(text) || text.contains('$') {
        return None;
    }
    let rest = text.strip_prefix("if")?.strip_prefix([' ', '\t'])?;
    let (test, after) = rest.split_once(';')?;
    let [open, flag, path, close] = test.split_whitespace().collect::<Vec<_>>()[..] else {
        return None;
    };
    if open != "[" || close != "]" || !matches!(flag, "-d" | "-f") || !literal(path) {
        return None;
    }
    let body = after_keyword(after.trim_start(), "then")?;
    let body = without_closing(body, "fi")?;
    if body.is_empty() {
        return None;
    }
    let root = std::fs::canonicalize(workspace).ok()?;
    let target = std::fs::canonicalize(root.join(path)).ok()?;
    let holds = target.starts_with(&root)
        && match flag {
            "-d" => target.is_dir(),
            _ => target.is_file(),
        };
    holds.then(|| body.to_owned())
}
