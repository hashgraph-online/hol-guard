//! Whether a background job is one the foreground reading refuses.
//!
//! Backgrounding changes why the parser stops, and the background reading asks
//! less of a command than the foreground one. A job is asked the foreground
//! question on its own, so a `&` cannot turn a refusal into a review.

use crate::pretool::PathContext;

/// True when `text`, run in the foreground, gets no floor: an evaluation
/// failure on it stays a block.
///
/// The pid of an earlier job (`$!`) means nothing in the foreground, so it is
/// read as a number, and the statements that save it and use it are left out.
/// The rest of the job is still asked.
pub(crate) fn refused_in_foreground(text: &str, context: PathContext<'_>) -> bool {
    let Some(text) = without_job_pid(text) else {
        return false;
    };
    crate::parse_command(&crate::CommandModelRequestV1 {
        command: text,
        dialect: "posix".to_owned(),
        transport: "shell_string".to_owned(),
        extraction_provenance: "pre-tool-generic".to_owned(),
    })
    .is_ok_and(|command| !super::reviewable_structure(&command, context))
}

/// `text` with no `$!` the shell would expand. `None` when leaving a statement
/// out would break a loop or a condition, or leaves nothing to ask about.
fn without_job_pid(text: &str) -> Option<String> {
    let (numbered, statements) = read(text);
    let saved: Vec<&str> = statements
        .iter()
        .filter_map(|statement| statement.strip_suffix("=$!"))
        .filter(|name| {
            !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        })
        .collect();
    if saved.is_empty() {
        return Some(numbered);
    }
    let compound = |statement: &str| {
        matches!(
            statement.split_whitespace().next(),
            Some("for" | "while" | "until" | "if" | "case" | "select" | "do" | "then" | "{" | "(")
        )
    };
    if statements.iter().any(|statement| compound(statement)) {
        return None;
    }
    let rest: Vec<String> = statements
        .iter()
        .filter(|statement| {
            !saved.iter().any(|name| {
                statement.strip_suffix("=$!") == Some(*name) || names_variable(statement, name)
            })
        })
        .map(|statement| read(statement).0)
        .collect();
    (!rest.is_empty()).then(|| rest.join("; "))
}

/// Whether `statement` spells `$name` or `${name…`, in any quotes.
fn names_variable(statement: &str, name: &str) -> bool {
    statement.split('$').skip(1).any(|after| {
        let after = after.strip_prefix('{').unwrap_or(after);
        after
            .strip_prefix(name)
            .is_some_and(|next| !next.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_'))
    })
}

/// `text` with every `$!` the shell expands written as a number, and its
/// statements as written, split at each `;` and newline outside quotes.
fn read(text: &str) -> (String, Vec<&str>) {
    let mut numbered = String::with_capacity(text.len());
    let mut statements = Vec::new();
    let mut start = 0;
    let mut quote = None;
    let mut chars = text.char_indices().peekable();
    while let Some((at, character)) = chars.next() {
        match (quote, character) {
            (None | Some('"'), '\\') => {
                numbered.push(character);
                if let Some((_, escaped)) = chars.next() {
                    numbered.push(escaped);
                }
                continue;
            }
            (None | Some('"'), '$') if chars.peek().is_some_and(|(_, next)| *next == '!') => {
                chars.next();
                numbered.push('1');
                continue;
            }
            (None, '\'' | '"') => quote = Some(character),
            (Some(open), _) if open == character => quote = None,
            (None, ';' | '\n') => {
                statements.push(text[start..at].trim());
                start = at + 1;
            }
            _ => {}
        }
        numbered.push(character);
    }
    statements.push(text[start..].trim());
    statements.retain(|statement| !statement.is_empty());
    (numbered, statements)
}

#[cfg(test)]
#[path = "native_command_unmodeled_job_tests.rs"]
mod tests;
