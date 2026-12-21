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

use guard_contracts::NativeCommandObservationBatchV1;

use super::CompiledNativeCommandControls;
use crate::{parse_command, CanonicalCommandV1, CommandModelRequestV1};

/// Pieces read before the text is left to its floor alone.
const MAX_PIECES: usize = 32;

impl CompiledNativeCommandControls {
    /// The observations the extension rules record for each top-level command
    /// of `command`, or none when the text holds a single command or cannot be
    /// split plainly. A piece whose check fails or runs out of time returns
    /// that failure, so the card reports a check that did not finish.
    pub(super) fn piece_observations(
        &self,
        command: &CanonicalCommandV1,
        deadline: Option<std::time::Instant>,
        context: crate::pretool::PathContext<'_>,
        environment: Option<&guard_contracts::GuardExecutionEnvironmentV1>,
    ) -> Result<NativeCommandObservationBatchV1, &'static str> {
        let mut batch = NativeCommandObservationBatchV1::default();
        let pieces = top_level_pieces(&command.normalized_text);
        if pieces.len() < 2 || pieces.len() > MAX_PIECES {
            return Ok(batch);
        }
        for piece in pieces {
            let Ok(model) = parse_command(&CommandModelRequestV1 {
                command: piece,
                dialect: command.dialect.clone(),
                transport: command.transport.clone(),
                extraction_provenance: command.extraction_provenance.clone(),
            }) else {
                continue;
            };
            match self.observe_command(&model, deadline, context, environment) {
                Ok((observed, _)) => merge(&mut batch, observed),
                // A piece this evaluator does not model, and that no floor
                // bounds, leaves the floor of the whole text to decide.
                Err(error) if super::UNMODELED_ERRORS.contains(&error) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(batch)
    }
}

pub(super) fn merge(
    batch: &mut NativeCommandObservationBatchV1,
    observed: NativeCommandObservationBatchV1,
) {
    for observation in observed.observations {
        if !batch.observations.contains(&observation) {
            batch.observations.push(observation);
        }
    }
    for observation in observed.permission_observations {
        if !batch.permission_observations.contains(&observation) {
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
/// background `&` or a line break; a pipeline stays one piece. A heredoc whose
/// end cannot be found leaves nothing to split.
pub(super) fn top_level_pieces(text: &str) -> Vec<String> {
    let mut pieces = Vec::new();
    let mut rest = text;
    while !rest.is_empty() {
        let line_end = rest.find('\n').map_or(rest.len(), |at| at + 1);
        let line = &rest[..line_end];
        if !line.contains("<<") || line.contains("<<<") {
            pieces.extend(crate::data_flow::split_top_level_commands(line));
            rest = &rest[line_end..];
            continue;
        }
        let Some(heredoc) = super::heredoc::first_heredoc(rest) else {
            return Vec::new();
        };
        let strip_tabs = line
            .split_once("<<")
            .is_some_and(|(_, after)| after.starts_with('-'));
        let mut end = line_end;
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

#[cfg(test)]
#[path = "native_command_unmodeled_pieces_tests.rs"]
mod tests;
