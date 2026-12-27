//! The rules that own each top-level command of a text the parser leaves
//! unmodelled.
//!
//! A script of several lines takes the unmodelled floor as a whole as soon as
//! one line holds something the parser does not model, such as a heredoc that
//! writes a file or an output redirect. The floor bounds the owners and holds
//! the script for review, but no extension rule matched the commands in it:
//! `cat > run.sh <<'EOF' … EOF` followed by `scp run.sh web-1:/tmp/` named no
//! rule, so a disabled permission for the file transfer did not block it.
//!
//! An extension rule can only tighten a decision, so each top-level command is
//! evaluated on its own, the same way the whole text would be, and its
//! observations are added to the floor already in place. The floor is never
//! lowered, and no allow proof reads a piece.

use std::collections::{HashSet, VecDeque};

use guard_contracts::NativeCommandObservationBatchV1;

use super::CompiledNativeCommandControls;
use crate::CanonicalCommandV1;

/// Commands read before the rest of the text is left to its floor alone. It
/// matches the number of segments the parser itself accepts.
const MAX_COMMANDS: usize = 128;

/// How far commands written inside one another are followed.
const MAX_DEPTH: usize = 8;

impl CompiledNativeCommandControls {
    /// The observations the extension rules record for each command of
    /// `command`: every top-level one of a script of several, and every one
    /// written inside a text the parser leaves unmodelled (see `nested`). A
    /// command whose check fails is passed over, so a cleanup line the
    /// evaluator cannot read does not hide the rule of the remote login after
    /// it, and the read ends once the deadline passes. A failure is not
    /// recorded: the floor of the whole text already holds the script, and
    /// this check is only extra evidence, so it never turns a held script
    /// into a check that could not run. The strictest floor a command takes
    /// comes back beside the matches.
    pub(super) fn piece_observations(
        &self,
        command: &CanonicalCommandV1,
        bound: Vec<String>,
        deadline: Option<std::time::Instant>,
        context: crate::pretool::PathContext<'_>,
        environment: Option<&guard_contracts::GuardExecutionEnvironmentV1>,
    ) -> (NativeCommandObservationBatchV1, Option<&'static str>) {
        let mut batch = NativeCommandObservationBatchV1::default();
        let mut floor = None;
        // The caller has read the whole text, so only what it holds is left.
        // `bound` is that text with the programs its variables name written
        // out (see `bound`), so it is a command to read as well.
        let mut pending: VecDeque<(String, usize)> = commands_in(&command.normalized_text)
            .into_iter()
            .chain(bound.iter().flat_map(|text| commands_in(text)))
            .map(|text| (text, 1))
            .collect();
        let mut seen = HashSet::new();
        while let Some((text, depth)) = pending.pop_front() {
            if deadline.is_some_and(|deadline| std::time::Instant::now() >= deadline) {
                break;
            }
            // A line a script repeats is read once.
            if !seen.insert(text.clone()) {
                continue;
            }
            if seen.len() > MAX_COMMANDS {
                break;
            }
            let Some(model) = super::inner::model_of(command, &text) else {
                continue;
            };
            let unmodeled = match self.observe_whole(&model, deadline, context, environment) {
                Ok((mut observed, piece_floor)) => {
                    observed.evaluation_error = None;
                    merge(&mut batch, observed);
                    floor = stronger(floor, piece_floor);
                    piece_floor.is_some()
                }
                // No floor bounds this command by itself, so the floor of the
                // whole text decides. The rules that own the program inside
                // it still apply: `timeout 60 ssh web-1 'bash -s' < run.sh`
                // matched them alone but not after a line that wrote a file.
                Err(error) if super::UNMODELED_ERRORS.contains(&error) => {
                    if let Ok(observed) =
                        self.inner_program_observations(&model, deadline, context, environment)
                    {
                        merge(&mut batch, observed);
                    }
                    true
                }
                Err(_) => false,
            };
            let holds = unmodeled || super::nested::may_hold_a_command(&model.normalized_text);
            if holds && depth < MAX_DEPTH {
                pending.extend(
                    commands_in(&model.normalized_text)
                        .into_iter()
                        .map(|inside| (inside, depth + 1)),
                );
            }
        }
        (batch, floor)
    }
}

/// The commands `text` holds: its top-level ones when it has several, or else
/// the ones written inside it.
fn commands_in(text: &str) -> Vec<String> {
    let pieces = top_level_pieces(text);
    if pieces.len() > 1 {
        pieces
    } else {
        super::nested::nested_commands(text)
    }
}

/// The stricter of two floors. A piece's floor, such as the block a disabled
/// permission sets for an unmodelled command, holds for the whole script.
pub(super) fn stronger(
    current: Option<&'static str>,
    next: Option<&'static str>,
) -> Option<&'static str> {
    match (current, next) {
        (Some(current), Some(next)) => Some(
            if super::super::floor::rank(next) > super::super::floor::rank(current) {
                next
            } else {
                current
            },
        ),
        (current, next) => current.or(next),
    }
}

pub(super) fn merge(
    batch: &mut NativeCommandObservationBatchV1,
    observed: NativeCommandObservationBatchV1,
) {
    // The evidence contract names each rule and each permission once, and
    // rejects the whole batch otherwise, so the first match of a rule stands.
    for observation in observed.observations {
        if !batch
            .observations
            .iter()
            .any(|kept| kept.rule_id == observation.rule_id)
        {
            batch.observations.push(observation);
        }
    }
    for observation in observed.permission_observations {
        if !batch
            .permission_observations
            .iter()
            .any(|kept| kept.permission_id == observation.permission_id)
        {
            batch.permission_observations.push(observation);
        }
    }
    if batch.evaluation_error.is_none() {
        batch.evaluation_error = observed.evaluation_error;
    }
}

/// The top-level commands of `text`. A line that opens a heredoc stays whole
/// together with its body, since the body is that line's input and may hold
/// any separator. Every other line is split at an unquoted `;`, `&&`, `||`, a
/// background `&` or a line break; a pipeline stays one piece, and a comment
/// is dropped first. A line is read on past a line break inside quotes or
/// after a backslash, so text a quoted word spans is never taken for a
/// command. A heredoc whose end cannot be found, or a quote that never
/// closes, leaves nothing to split.
pub(super) fn top_level_pieces(text: &str) -> Vec<String> {
    let mut pieces = Vec::new();
    let mut rest = text;
    while !rest.is_empty() {
        let Some(line) = logical_line(rest) else {
            return Vec::new();
        };
        let Some(operator) = line.heredoc_at else {
            // A backslash-newline outside single quotes joins two lines and
            // adds nothing, so it goes before the line is split, and a
            // comment cut after one leaves no dangling backslash. An
            // operator it joins, as `<` and `<` across the break, is one
            // this reader did not see, so the script is left to its floor.
            if line.joins_an_operator {
                return Vec::new();
            }
            let mut code = String::with_capacity(line.code_end);
            let mut from = 0;
            for &at in &line.continuations {
                code.push_str(&rest[from..at]);
                from = at + 2;
            }
            code.push_str(&rest[from.min(line.code_end)..line.code_end]);
            pieces.extend(crate::data_flow::split_top_level_commands(&code));
            rest = &rest[line.end..];
            continue;
        };
        let opening = &rest[..line.end];
        // The heredoc reader takes the opening line to be one physical line.
        if line.joins_an_operator || opening.trim_end_matches('\n').contains('\n') {
            return Vec::new();
        }
        // The heredoc reader takes the first `<<` on the line for the
        // operator, so each quoted `<` before it is read as a space, which
        // keeps every offset in place.
        let masked = format!(
            "{}{}",
            opening[..operator].replace('<', " "),
            &rest[operator..]
        );
        let Some(heredoc) = super::heredoc::first_heredoc(&masked) else {
            return Vec::new();
        };
        let strip_tabs = opening[operator + 2..].starts_with('-');
        let mut end = line.end;
        let mut closed = false;
        for body_line in heredoc.body.split_inclusive('\n') {
            end += body_line.len();
            let candidate = body_line.trim_end_matches('\n');
            let candidate = if strip_tabs {
                candidate.trim_start_matches('\t')
            } else {
                candidate
            };
            if candidate == heredoc.delimiter {
                closed = true;
                break;
            }
        }
        if !closed {
            return Vec::new();
        }
        pieces.push(rest[..end].trim_end_matches('\n').to_owned());
        rest = &rest[end..];
    }
    pieces
}

/// The first logical line of a text, as byte offsets into it.
pub(super) struct LogicalLine {
    /// Just past the line break that ends it: one outside quotes and not
    /// escaped by a backslash, or the one that ends a comment.
    pub(super) end: usize,
    /// Where a comment on it starts, or `end` when it has none.
    pub(super) code_end: usize,
    /// Where it opens a heredoc: the first `<<` outside quotes and comments
    /// that is not a here-string's `<<<`.
    heredoc_at: Option<usize>,
    /// Where each backslash of a backslash-newline outside single quotes is.
    continuations: Vec<usize>,
    /// Whether such a continuation joins a `<` before it to a `<` after it.
    joins_an_operator: bool,
}

impl LogicalLine {
    pub(super) fn opens_a_heredoc(&self) -> bool {
        self.heredoc_at.is_some()
    }
}

/// The first logical line of `text`, or `None` when a quote is still open at
/// the end of the text. A `#` starts a comment only where it starts a word,
/// so `x\ #` keeps it inside the word an escaped space joined.
pub(super) fn logical_line(text: &str) -> Option<LogicalLine> {
    let (mut single, mut double, mut escaped) = (false, false, false);
    let mut heredoc_at = None;
    // Whether the next character starts a word.
    let mut word_start = true;
    let mut before_escape = false;
    let mut after_angle = false;
    let mut angle_before_escape = false;
    let mut continuations = Vec::new();
    let mut joins_an_operator = false;
    for (index, character) in text.char_indices() {
        let mut boundary = false;
        let angle = !single && !escaped && !double && character == '<';
        if single {
            single = character != '\'';
        } else if escaped {
            escaped = false;
            // A backslash-newline joins two lines and adds nothing, so the
            // boundary before the backslash still holds after it.
            boundary = character == '\n' && before_escape;
            if character == '\n' {
                continuations.push(index - 1);
                joins_an_operator |= angle_before_escape && text[index + 1..].starts_with('<');
            }
        } else if character == '\\' {
            escaped = true;
            before_escape = word_start;
            angle_before_escape = after_angle;
        } else if double {
            double = character != '"';
        } else {
            match character {
                '\'' => single = true,
                '"' => double = true,
                '\n' => {
                    return Some(LogicalLine {
                        end: index + 1,
                        code_end: index + 1,
                        heredoc_at,
                        continuations,
                        joins_an_operator,
                    })
                }
                '<' if !after_angle && heredoc_at.is_none() => {
                    let rest = &text[index..];
                    if rest.starts_with("<<") && !rest.starts_with("<<<") {
                        heredoc_at = Some(index);
                    }
                }
                '#' if word_start => {
                    let end = text[index..]
                        .find('\n')
                        .map_or(text.len(), |at| index + at + 1);
                    return Some(LogicalLine {
                        end,
                        code_end: index,
                        heredoc_at,
                        continuations,
                        joins_an_operator,
                    });
                }
                ';' | '&' | '|' | '(' | ')' => boundary = true,
                other => boundary = other.is_whitespace(),
            }
        }
        word_start = boundary;
        after_angle = angle;
    }
    (!single && !double).then_some(LogicalLine {
        end: text.len(),
        code_end: text.len(),
        heredoc_at,
        continuations,
        joins_an_operator,
    })
}

#[cfg(test)]
#[path = "native_command_unmodeled_pieces_tests.rs"]
mod tests;
