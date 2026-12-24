//! A command list piped as one stream into text filters:
//! `{ rg -l a src/one.ts; rg -l a src/two.ts; } | head -100`, which is also
//! what a loop piped the same way unrolls to. A list in parentheses is not read
//! here: it keeps the decision it already has.
//!
//! The filters only reshape what they read and print it, so the stream they
//! read changes what is shown and nothing else. The group is therefore as safe
//! as its list run on its own, provided each filter is safe after any
//! producer. Both halves are decided by the ordinary proofs: the list as the
//! text inside the braces, and the filters behind a constant producer.
//!
//! Only a filter whose proof does not depend on what it reads qualifies.
//! `xargs`, an interpreter or a `while read` loop turn their input into
//! commands or file names, so the producer is part of what they run, and
//! splitting the stream from them would decide a different command. Those
//! keep the group's review.
//!
//! Only an allow is taken from this reading. The rewritten text is never what
//! runs: a sandbox or a saved decision has to stay bound to the submitted
//! command, so anything short of an allow keeps the group's own decision.

use super::{CommandModelRequestV1, PreToolDecisionV1};

const MAX_COMMAND_BYTES: usize = 8192;

/// Filters that read standard input and print a reshaping of it. Their
/// options are still screened by the proof the filters half goes through.
///
/// `awk` and `sed` qualify because that proof admits only a program that
/// neither runs a command nor opens a file named by what it reads: the awk
/// screen refuses `system`, `getline`, `ENVIRON`, pipes and redirects, and
/// the sed screen refuses `w`, `e` and in-place edits. What either reads can
/// change only the text it prints.
const FILTERS: &[&str] = &[
    "head", "tail", "wc", "sort", "uniq", "grep", "egrep", "fgrep", "rg", "cut", "tr", "cat", "nl",
    "tac", "rev", "fold", "column", "jq", "awk", "sed",
];

/// The list inside a leading brace group and the filter stages piped after
/// it, or `None` unless the command is exactly `{ LIST; } | FILTER...`.
pub(super) fn split(command: &str) -> Option<(String, String)> {
    let command = command.trim();
    if command.len() > MAX_COMMAND_BYTES || command.contains("<<") {
        return None;
    }
    let chars: Vec<char> = command.chars().collect();
    let (open, close) = super::brace_group::unquoted_braces(&chars)?;
    if open != 0 || !chars.get(1).is_some_and(|c| c.is_whitespace()) {
        return None;
    }
    let inner: String = chars[1..close].iter().collect();
    let body = inner.trim_end().strip_suffix(';')?.trim();
    // A `#` that may open a comment could hide the close from the shell, as
    // in `{ echo a # ; } | head`, which it reads as a group left open.
    if opens_a_comment(body) {
        return None;
    }
    let after: String = chars[close + 1..].iter().collect();
    let filters = filter_tail(&after)?;
    (!body.is_empty()).then(|| (body.to_owned(), filters))
}

/// Whether a `#` starts a word anywhere in the text. Quotes are not read: a
/// quoted match only keeps the group's review.
fn opens_a_comment(text: &str) -> bool {
    let mut at_word_start = true;
    text.chars().any(|c| {
        let opens = at_word_start && c == '#';
        at_word_start = c.is_whitespace() || matches!(c, ';' | '&' | '|' | '(' | ')' | '<' | '>');
        opens
    })
}

/// The stages after a group or a loop's `done`, when they are a pipe into
/// filters this reading admits: the text after the `|`, or `None`.
///
/// The group's error output may join the pipe (`2>&1 |`, `|&`) or be thrown
/// away (`2>/dev/null |`): the filters print whatever they read, so neither
/// changes what runs.
pub(super) fn filter_tail(tail: &str) -> Option<String> {
    let piped = without_error_output(tail);
    let filters = piped.trim_start_matches([' ', '\t']).strip_prefix('|')?;
    let filters = filters.strip_prefix('&').unwrap_or(filters).trim();
    (!filters.starts_with('|') && filter_stages(filters)).then(|| filters.to_owned())
}

/// The tail after a redirection that only joins or drops error output. The
/// blank before it is required: `}2>&1` is a word, not the end of a group. A
/// line break there ends the command, so the redirection is not its own.
fn without_error_output(tail: &str) -> &str {
    let trimmed = tail.trim_start_matches([' ', '\t']);
    if trimmed.len() == tail.len() {
        return tail;
    }
    ["2>&1", "2>/dev/null", "2> /dev/null"]
        .iter()
        .find_map(|redirect| trimmed.strip_prefix(redirect))
        .filter(|rest| rest.starts_with([' ', '\t', '|']))
        .unwrap_or(tail)
}

/// Whether the text is one or more `|`-separated stages, each starting with
/// a filter word, with nothing the shell would read as another command,
/// an expansion or a redirection.
fn filter_stages(text: &str) -> bool {
    let mut stages: Vec<String> = vec![String::new()];
    let mut single = false;
    let mut double = false;
    for c in text.chars() {
        if single {
            single = c != '\'';
        } else if double {
            if matches!(c, '$' | '`' | '\\') {
                return false;
            }
            double = c != '"';
        } else {
            match c {
                '\'' => single = true,
                '"' => double = true,
                '|' => {
                    stages.push(String::new());
                    continue;
                }
                ';' | '&' | '\n' | '<' | '>' | '$' | '`' | '\\' | '(' | ')' | '{' | '}' | '#'
                | '*' | '?' | '[' | '~' => return false,
                _ => {}
            }
        }
        if let Some(stage) = stages.last_mut() {
            stage.push(c);
        }
    }
    !single
        && !double
        && stages.iter().all(|stage| {
            stage
                .split_whitespace()
                .next()
                .is_some_and(|word| FILTERS.contains(&word))
        })
}

/// The group's decision read as its list and its filters, when both halves
/// are allowed on their own.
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
    let (body, filters) = split(&request.command)?;
    let half = |command: String| CommandModelRequestV1 {
        command,
        ..request.clone()
    };
    let filtered = super::evaluate_single_command(
        &half(format!("printf x | {filters}")),
        home_dir,
        cwd,
        deadline,
        execution_environment,
        guard_home,
    )
    .ok()?;
    if filtered.minimum_action != "allow" {
        return None;
    }
    let mut listed = super::evaluate_rewritten(
        &half(body),
        home_dir,
        cwd,
        deadline,
        execution_environment,
        guard_home,
        round + 1,
    )
    .ok()?;
    if listed.minimum_action != "allow" {
        return None;
    }
    // Extension controls read the decision's model, so the filters ride
    // along behind the list: a rule written for `sort` must still see it.
    // The constant producer is the only segment dropped, and anything else
    // in its place keeps the group's review.
    let mut filter_segments = filtered.command_model.segments.into_iter();
    if filter_segments
        .next()
        .is_none_or(|producer| producer.executable.as_deref() != Some("printf"))
    {
        return None;
    }
    listed.command_model.segments.extend(filter_segments);
    Some(listed)
}

#[cfg(test)]
#[path = "piped_group_tests.rs"]
mod tests;
