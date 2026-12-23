//! `cd "$(mktemp -d)" && node ../src/cli.js list` or `echo "$(date +%F)"`
//! substitute a command whose only effect is the value it prints. The
//! canonical parser models no substitution, so the whole chain could not be
//! evaluated. When every substitution is such a value producer, and each one
//! is allowed as its own command, the value is written as a fixed stand-in
//! and the rest of the chain is judged on its literal words.
//!
//! A stand-in never names more than the real value could: a temporary path
//! becomes an absolute path under a root that does not exist, so it is never
//! inside the workspace, a temporary root or a writable target, and a date
//! becomes a plain name with no path, glob or option meaning. Literal text
//! around a substitution stays in place for the sensitive-path screens.
//! Anything else returns `None`, so the substitution stays opaque.
//!
//! That holds while the value is read as a whole word. A word that also
//! carries a pattern character is not projected at all: the stand-in's own
//! spelling decides what the pattern matches, so a proof that walks the
//! projected pattern would answer for a different set of files than the
//! shell's. `rg TODO -g "$(date +%Y)*"` projects to a pattern matching
//! nothing while the real one matches every name beginning with the year,
//! `2026-prod.env` among them.
//!
//! Whole quoted messages use the literal text reader. Unquoted heredoc
//! expansions and unterminated bodies stay opaque.

use super::MAX_COMMAND_CHARS;
use crate::shell_structure::{
    extract_command_substitution_spans, extract_heredocs, mask_heredoc_bodies,
    ShellCommandSubstitution,
};
use quoted::{heredoc_value, printf_value};

#[path = "chain_literals_quoted.rs"]
mod quoted;

/// Absent root of the temporary-path stand-in.
const TEMPORARY_ROOT: &str = "/hol-guard-substituted";
/// Stand-in for the fresh path `mktemp` prints.
pub(super) const TEMPORARY_VALUE: &str = "/hol-guard-substituted/temporary-path";
/// Stand-in for the digits and separators a bounded `date` format prints.
pub(super) const DATE_VALUE: &str = "hol-guard-substituted-date";

const MAX_SUBSTITUTIONS: usize = 8;
/// The most standalone assignments of a substitution read out of one chain.
const MAX_ASSIGNMENTS: usize = 4;
const MAX_BODY_CHARS: usize = 128;

/// Conversions that print only digits, `-` or `:`, never a space, a letter
/// or a path separator.
const DATE_CONVERSIONS: &str = "FHMSTYdjmsuwy";

/// The command with every command substitution replaced by its stand-in;
/// `None` when any substitution is not a known value producer, `allowed`
/// refuses its text as a command of its own, or a temporary path could be
/// steered (`TMPDIR`) or climbed out of (`..`).
pub(crate) fn project(command: &str, allowed: impl Fn(&str) -> bool) -> Option<String> {
    project_with(command, &allowed, MAX_ASSIGNMENTS)
}

/// [`project`], reading up to `budget` standalone assignments of a
/// substitution out of the chain when the chain does not project as written
/// (see the `assigned` module).
fn project_with(command: &str, allowed: &dyn Fn(&str) -> bool, budget: usize) -> Option<String> {
    if let Some(projected) = project_direct(command, allowed) {
        return Some(projected);
    }
    if budget == 0
        || command.len() > MAX_COMMAND_CHARS
        || command
            .chars()
            .any(|c| c.is_control() && !matches!(c, '\t' | '\n'))
    {
        return None;
    }
    let inlined = assigned::inline_one(command)?;
    if !allowed(&inlined.judged) {
        return None;
    }
    match substitution_spans(&inlined.text) {
        Some((spans, _)) if spans.is_empty() => Some(inlined.text),
        _ => project_with(&inlined.text, allowed, budget - 1),
    }
}

fn project_direct(command: &str, allowed: &dyn Fn(&str) -> bool) -> Option<String> {
    if command.len() > MAX_COMMAND_CHARS
        || command
            .chars()
            .any(|c| c.is_control() && !matches!(c, '\t' | '\n'))
    {
        return None;
    }
    let (substitutions, masked) = substitution_spans(command)?;
    if substitutions.is_empty() || substitutions.len() > MAX_SUBSTITUTIONS {
        return None;
    }
    let chars: Vec<char> = command.chars().collect();
    let masked: Vec<char> = masked.chars().collect();
    let messages: Vec<_> = substitutions
        .iter()
        .map(|substitution| commit_message::message_slot(&masked, &substitutions, substitution))
        .collect();
    // Text outside ASCII stands in a commit message, which the projection
    // writes without it, or outside every substitution as plain text the
    // shell passes through as is.
    let in_message = |at: usize| {
        substitutions
            .iter()
            .zip(&messages)
            .any(|(substitution, message)| {
                message.is_some() && substitution.body_start <= at && at < substitution.body_end
            })
    };
    if chars.iter().enumerate().any(|(at, character)| {
        !character.is_ascii()
            && !in_message(at)
            && (substitutions.iter().any(|s| s.start <= at && at < s.end)
                || !super::lex::plain_non_ascii(&chars, at))
    }) {
        return None;
    }
    // Each substitution's own text, replaced by a character that is neither a
    // pattern nor a word break. The word around a substitution is read from
    // this: what the substitution prints is one value, so a `[` the inner
    // command spells is never a pattern the shell expands around it.
    let mut patterned = masked.clone();
    for substitution in &substitutions {
        for character in patterned
            .iter_mut()
            .take(substitution.body_end.min(masked.len()))
            .skip(substitution.body_start.min(masked.len()))
        {
            *character = 'x';
        }
    }
    let mut out = String::with_capacity(command.len());
    // The command with every word each Git lookup can print: its hash,
    // nothing (outside a repository), or for a bare `rev-parse` that misses,
    // its operand.
    let mut readings = git_value::Readings::default();
    // The projection's shell text, heredoc bodies still blanked.
    let mut shell = String::with_capacity(command.len());
    let mut cursor = 0usize;
    let mut judged: Vec<String> = Vec::new();
    let mut temporary = false;
    for (substitution, &message_slot) in substitutions.iter().zip(&messages) {
        let message = message_slot.is_some();
        let (open, close) = match substitution.kind {
            "dollar" => ("$(", ")"),
            _ => ("`", "`"),
        };
        // A `gh api` endpoint slot is one double-quoted word, where `?` and
        // `&` in a query are literal and match nothing. The same holds for a
        // whole quoted word a print shows.
        if substitution.start < cursor
            || (patterned_word(&patterned, substitution)
                && !display::gh_endpoint::endpoint_slot(&masked, &substitutions, substitution)
                && !display::printed_word(&masked, &substitutions, substitution))
        {
            return None;
        }
        let (value, judged_text, heredoc) =
            match heredoc_value(&chars, &masked, substitution, message_slot) {
                // The heredoc is the whole of what the `cat` reads, so judging
                // the bare `cat` is judging the command the shell runs.
                Some(value) => (value, "cat".to_owned(), true),
                None => match printf_value(&chars, &masked, substitution, message) {
                    // The format is the whole of what `printf` reads, so the
                    // bare `printf` is the command the shell runs.
                    Some(value) => (value, "printf".to_owned(), true),
                    // A message neither form reads is never a stand-in.
                    None if !substitution.body.is_ascii() => return None,
                    None => {
                        let text: String = chars
                            .get(substitution.start..substitution.end)?
                            .iter()
                            .collect();
                        let inner = text
                            .strip_prefix(open)
                            .and_then(|rest| rest.strip_suffix(close))?;
                        if inner.trim() != substitution.body {
                            return None;
                        }
                        // A count arithmetic reads is a number (`display::arithmetic`).
                        let counted =
                            display::arithmetic::stand_in(&masked, &substitutions, substitution);
                        let value = match counted.or_else(|| stand_in(&substitution.body)) {
                            // The message of the last commit, printed by Git
                            // into the message slot of a new one (`commit_message`).
                            _ if message && commit_message::logged_message(&substitution.body) => {
                                commit_message::LOGGED_VALUE
                            }
                            // A lookup can print nothing; only a Git command reads
                            // a missing revision as the same kind of operation.
                            Some(value)
                                if slot_reads(value, &masked, &substitutions, substitution) =>
                            {
                                value
                            }
                            // A value that is only printed needs no stand-in of its
                            // own shape (`display`).
                            // So does a value that is only compared as a string
                            // (`display::compared`), or one that fills part of
                            // a `gh api` endpoint (`display::gh_endpoint`).
                            _ if display::display_slot(&masked, &substitutions, substitution)
                                || display::compared::compared(
                                    &masked,
                                    &substitutions,
                                    substitution,
                                )
                                || display::gh_endpoint::endpoint_slot(
                                    &masked,
                                    &substitutions,
                                    substitution,
                                ) =>
                            {
                                display::DISPLAY_VALUE
                            }
                            // A value that only narrows a read (`read_value`).
                            _ => read_value::stand_in(&masked, &substitutions, substitution)?,
                        };
                        let judged = display::entered::judged(&masked, substitution, value);
                        (value.to_owned(), judged, false)
                    }
                },
            };
        // A heredoc that holds `1` prints exactly that; only a lookup's
        // stand-in depends on the place it fills.
        if (!heredoc || value == git_value::COMMIT_VALUE)
            && !slot_reads(&value, &masked, &substitutions, substitution)
        {
            return None;
        }
        if !judged.contains(&judged_text) {
            judged.push(judged_text);
        }
        temporary |= value == TEMPORARY_VALUE;
        out.extend(&chars[cursor..substitution.start]);
        readings.text(chars[cursor..substitution.start].iter().copied());
        out.push_str(&value);
        if value == git_value::COMMIT_VALUE {
            let mut printed = vec![value.clone(), String::new()];
            printed.extend(git_value::echoed_in(&masked, substitution));
            readings.lookup(printed);
        } else {
            readings.literal(&value);
        }
        shell.extend(&masked[cursor..substitution.start]);
        cursor = substitution.end;
    }
    out.extend(&chars[cursor..]);
    readings.text(chars[cursor..].iter().copied());
    shell.extend(&masked[cursor..]);
    // An empty lookup shifts the words after it, so that command must pass
    // too; so must the one a bare `rev-parse` that misses prints into, in
    // every combination with the other lookups.
    judged.extend(readings.others()?);
    // A substitution the scan did not delimit is still in the text; a `$((`
    // left is arithmetic whose substitutions the scan did delimit.
    if shell.replace("$((", "").contains("$(") || shell.contains('`') {
        return None;
    }
    if temporary
        && (command.contains("..")
            || command.contains("TMPDIR")
            || std::fs::symlink_metadata(TEMPORARY_ROOT).is_ok())
    {
        return None;
    }
    judged
        .iter()
        .all(|text| allowed(text.as_str()))
        .then_some(out)
}

/// Whether a bare `cat`, judged as a command of its own, runs without any
/// control refusing it.
///
/// It is the program a `$(cat <<'EOF' ...)` substitution runs, it reads only
/// the literal heredoc the projection already read, and no rule names it. On
/// a host with a workspace sandbox it therefore runs contained. A host with
/// no sandbox, Cursor's among them, has nowhere to contain it, so it gets the
/// plain review every command no rule proves gets, with nothing matched. That
/// review is not a refusal: the same `cat` prints the same message either
/// way, and judging the projected command is what decides the chain. A
/// control that did refuse it matches a rule or blocks, which this keeps.
pub(super) fn cat_unrefused(verdict: &guard_contracts::PreToolResultV1) -> bool {
    let contained = verdict.minimum_action == "sandbox-required"
        && verdict.reason_code == "native_workspace_containment_required";
    let unmatched = verdict
        .command_extensions
        .as_ref()
        .is_some_and(|extensions| {
            extensions.observations.is_empty()
                && extensions.permission_observations.is_empty()
                && extensions.evaluation_error.is_none()
                && extensions.binding.uncertainty_count == 0
        });
    contained
        || (verdict.minimum_action == "review"
            && verdict.reason_code == "native_command_review_required"
            && unmatched)
}

/// The literal text a `$(cat <<'EOF' ... EOF)` prints, when that is the whole
/// of the substitution and it stands alone inside double quotes.
///
/// The command substitutions the shell runs in `command`, read with every
/// heredoc body blanked, and that blanked text, which keeps each character's
/// index. `None` when a heredoc never closes, a `<<` is not a heredoc the
/// shared parser reads, or a body with an unquoted delimiter would expand a
/// substitution.
pub(super) fn substitution_spans(command: &str) -> Option<(Vec<ShellCommandSubstitution>, String)> {
    let heredocs = extract_heredocs(command);
    let masked = mask_heredoc_bodies(command, &heredocs);
    let operators = crate::shell_structure::heredoc_operators(&masked);
    let length = command.chars().count();
    let unsafe_body = heredocs.iter().any(|heredoc| {
        heredoc.body_end >= length
            || (!heredoc.quoted && (heredoc.body.contains("$(") || heredoc.body.contains('`')))
    });
    // Text without `<<` declares no heredoc, so there is nothing to mask and
    // no count to match. The count reads a double-quoted word that spans a
    // line, such as a commit message with a trailer after its substitution,
    // as unknown, which refused that message outright.
    if (command.contains("<<") && operators != heredocs.len()) || unsafe_body {
        return None;
    }
    Some((extract_command_substitution_spans(&masked), masked))
}

/// Whether the shell word holding `substitution` also carries a pattern
/// character.
///
/// The stand-in stands for the value, not for the set of names the value
/// would match. A proof that walks the projected pattern walks the stand-in's
/// spelling, so it answers for files the shell would never reach and misses
/// the ones it would. Word boundaries here are whitespace: quoting does not
/// matter, because the patterns that reach a tool as an argument (`rg -g`,
/// `find -name`) are the quoted ones.
fn patterned_word(chars: &[char], substitution: &ShellCommandSubstitution) -> bool {
    let start = chars[..substitution.start.min(chars.len())]
        .iter()
        .rposition(|c| c.is_ascii_whitespace())
        .map_or(0, |at| at + 1);
    let end = chars
        .get(substitution.end..)
        .and_then(|rest| rest.iter().position(|c| c.is_ascii_whitespace()))
        .map_or(chars.len(), |at| substitution.end + at);
    chars[start..end]
        .iter()
        .any(|c| matches!(c, '*' | '?' | '[' | '{'))
}

/// Whether the place `substitution` fills reads every value its lookup can
/// print, nothing included, as it reads the stand-in `value`.
fn slot_reads(
    value: &str,
    chars: &[char],
    spans: &[ShellCommandSubstitution],
    substitution: &ShellCommandSubstitution,
) -> bool {
    match value {
        git_value::COMMIT_VALUE => {
            git_value::in_git_command(chars, spans, substitution.start)
                && git_value::standalone(chars, substitution)
        }
        line_number::LINE_VALUE => line_number::opens_sed_range(chars, spans, substitution),
        gh_id::ID_VALUE => gh_id::id_slot(chars, spans, substitution),
        process_id::ID_VALUE => process_id::id_slot(chars, spans, substitution),
        _ => true,
    }
}

/// The stand-in for a substitution body that is one simple value-producing
/// command with literal arguments.
fn stand_in(body: &str) -> Option<&'static str> {
    if let Some(value) = git_value::stand_in(body)
        .or_else(|| line_number::stand_in(body))
        .or_else(|| gh_id::stand_in(body))
        .or_else(|| process_id::stand_in(body))
    {
        return Some(value);
    }
    if body.len() > MAX_BODY_CHARS
        || !body.chars().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, ' ' | '+' | '%' | '_' | ':' | '.' | '-')
        })
    {
        return None;
    }
    let words: Vec<&str> = body.split(' ').filter(|word| !word.is_empty()).collect();
    match words.split_first()? {
        (&"mktemp", arguments) => temporary_arguments(arguments).then_some(TEMPORARY_VALUE),
        (&"date", arguments) => date_arguments(arguments).then_some(DATE_VALUE),
        _ => None,
    }
}

/// `-d`, `-q` and `-t` in any grouping and at most one template naming a
/// unique leaf: no directory, no `-p` / `--tmpdir`, no dry-run `-u`.
fn temporary_arguments(arguments: &[&str]) -> bool {
    let mut template = false;
    for argument in arguments {
        if let Some(flags) = argument.strip_prefix('-') {
            if flags.is_empty() || !flags.chars().all(|c| matches!(c, 'd' | 'q' | 't')) {
                return false;
            }
        } else if template
            || !argument.ends_with("XXX")
            || !argument
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        {
            return false;
        } else {
            template = true;
        }
    }
    true
}

/// Optional `-u` and exactly one `+FORMAT` that starts with a conversion,
/// so the value never starts with `-`, and whose literal text is digits and
/// separators, so it can never spell a name such as `.env`.
fn date_arguments(arguments: &[&str]) -> bool {
    let mut format = None;
    for argument in arguments {
        if *argument == "-u" {
            continue;
        }
        match argument.strip_prefix('+') {
            Some(text) if format.is_none() => format = Some(text),
            _ => return false,
        }
    }
    let Some(format) = format.filter(|format| format.starts_with('%')) else {
        return false;
    };
    let mut chars = format.chars();
    while let Some(c) = chars.next() {
        let printed = match c {
            '%' => chars
                .next()
                .is_some_and(|conversion| DATE_CONVERSIONS.contains(conversion)),
            c => c.is_ascii_digit() || matches!(c, '-' | '_' | ':' | '.' | 'T' | 'Z'),
        };
        if !printed {
            return false;
        }
    }
    true
}

#[path = "chain_literals_assigned.rs"]
pub(crate) mod assigned;

#[path = "chain_literals_commit_message.rs"]
mod commit_message;
pub(crate) use commit_message::logged_message;

#[path = "chain_literals_display.rs"]
mod display;

#[path = "chain_literals_git_value.rs"]
mod git_value;
pub(crate) use git_value::listing::{commit_listing, line_filter, stages as listing_stages};

#[path = "chain_literals_line_number.rs"]
mod line_number;

#[path = "chain_literals_gh_id.rs"]
mod gh_id;
#[path = "chain_literals_listed_files.rs"]
pub(super) mod listed_files;

#[path = "chain_literals_process_id.rs"]
mod process_id;

#[path = "chain_literals_read_value.rs"]
mod read_value;
#[path = "chain_literals_shell_pid.rs"]
pub(super) mod shell_pid;

#[path = "chain_literals_temp_cd.rs"]
pub(crate) mod temp_cd;

#[cfg(test)]
#[path = "chain_literals_inert_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "chain_literals_display_whole_tests.rs"]
mod display_whole_tests;

#[cfg(test)]
#[path = "chain_literals_gh_text_tests.rs"]
mod gh_text_tests;

#[cfg(test)]
#[path = "chain_literals_logged_message_tests.rs"]
mod logged_message_tests;
