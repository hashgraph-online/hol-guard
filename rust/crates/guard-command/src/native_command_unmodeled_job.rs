//! Whether a background job is one the foreground reading refuses.
//!
//! Backgrounding changes why the parser stops, and the background reading asks
//! less of a command than the foreground one. A job is asked the foreground
//! question on its own, so a `&` cannot turn a refusal into a review.

use crate::pretool::PathContext;

/// True when `text`, run in the foreground, gets no floor: an evaluation
/// failure on it stays a block.
///
/// A job that reads an earlier job's pid (`$!`) is not a command on its own,
/// so it has no foreground reading to carry over.
pub(crate) fn refused_in_foreground(text: &str, context: PathContext<'_>) -> bool {
    if text.contains("$!") {
        return false;
    }
    crate::parse_command(&crate::CommandModelRequestV1 {
        command: text.to_owned(),
        dialect: "posix".to_owned(),
        transport: "shell_string".to_owned(),
        extraction_provenance: "pre-tool-generic".to_owned(),
    })
    .is_ok_and(|command| !super::reviewable_structure(&command, context))
}

#[cfg(test)]
#[path = "native_command_unmodeled_job_tests.rs"]
mod tests;
