//! A shell syntax check (`bash -n deploy.sh`) proved as the read it is.
//!
//! The parser models the segment only when its options keep the shell from
//! running anything (see `parser_shell_syntax_check.rs`). What is left is one
//! file the shell opens and parses, so the script takes the same read proof a
//! `cat` of it takes: a credential file, a sensitive directory or a path
//! outside the screens stays reviewed, because a syntax error quotes the
//! token it stopped at.

use super::PathContext;
use crate::CommandSegmentV1;

/// Whether the segment is a syntax check of a script the read screens admit.
pub(super) fn safe_segment(segment: &CommandSegmentV1, context: PathContext<'_>) -> bool {
    segment.environment_names.is_empty()
        && segment.wrapper_chain.is_empty()
        && crate::parser_wrappers::syntax_check_script(
            segment.executable.as_deref(),
            &segment.arguments,
        )
        .is_some_and(|script| super::safe_reads::command_read_target(script, context, false))
}
