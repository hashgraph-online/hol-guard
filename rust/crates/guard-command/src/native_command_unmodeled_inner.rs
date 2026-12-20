//! The rules that own the program behind a leading `nohup` or around a
//! heredoc.
//!
//! The parser leaves `nohup` unmodelled on purpose: when its standard output is
//! a terminal it appends the program's output to `nohup.out`, a file the text
//! never names, so the wrapped program's decision cannot stand for the whole
//! command. The unmodelled floor still reads through the prefix to bound the
//! owners, so `nohup ssh web-1 uptime` reached review, but no extension rule
//! ever matched it: the card named no rule, a disabled permission for the
//! program behind the prefix did not block it, and a rule whose floor is
//! stricter than review did not apply.
//!
//! A heredoc leaves the command unmodelled the same way, so
//! `ssh deploy@web-1 'bash -s' <<'EOF'` and `git push --force <<'EOF'` reached
//! that floor with no rule matched either. The body is data on standard input;
//! the command the shell runs is the text around it.
//!
//! An extension rule can only tighten a decision, so this module evaluates the
//! program behind the prefix, or the command without its heredocs, on its own
//! and hands its observations to the floor that is already in place. The command stays unmodelled: its floor
//! is never lowered, and no allow proof reads the inner command.

use guard_contracts::NativeCommandObservationBatchV1;

use super::CompiledNativeCommandControls;
use crate::{parse_command, CanonicalCommandV1, CommandModelRequestV1};

/// Stacked `nohup nohup …` levels read through before giving up.
const MAX_LEVELS: usize = 4;

impl CompiledNativeCommandControls {
    /// The observations the extension rules record for the program a leading
    /// `nohup` runs or the command around its heredocs, or none when the text
    /// has neither or what is left does not parse exactly. A failed or timed-out
    /// evaluation is returned, not dropped, so the card reports a check that
    /// did not finish instead of one that found nothing.
    pub(super) fn inner_program_observations(
        &self,
        command: &CanonicalCommandV1,
        deadline: Option<std::time::Instant>,
        context: crate::pretool::PathContext<'_>,
        environment: Option<&guard_contracts::GuardExecutionEnvironmentV1>,
    ) -> Result<NativeCommandObservationBatchV1, &'static str> {
        let Some(program) = inner_program(command) else {
            return Ok(NativeCommandObservationBatchV1::default());
        };
        match self.program.observe_in_with_dispatch(
            &program,
            &self.active_extensions,
            deadline,
            context,
            environment,
            Some(&self.candidate_index),
        ) {
            // A program this evaluator does not model leaves the floor
            // already in place to decide, as it did before.
            Err(error) if super::UNMODELED_ERRORS.contains(&error) => {
                Ok(NativeCommandObservationBatchV1::default())
            }
            observed => observed,
        }
    }
}

/// The exact model of the program a leading `nohup` runs, read from the
/// command without its heredocs, or of that command when no `nohup` leads it.
pub(super) fn inner_program(command: &CanonicalCommandV1) -> Option<CanonicalCommandV1> {
    let without = super::heredoc::without_heredoc_bodies(&command.normalized_text);
    let text = without.as_deref().unwrap_or(&command.normalized_text);
    let text = program_text(text).or(without.as_deref())?;
    let program = parse_command(&CommandModelRequestV1 {
        command: text.to_owned(),
        dialect: command.dialect.clone(),
        transport: command.transport.clone(),
        extraction_provenance: command.extraction_provenance.clone(),
    })
    .ok()?;
    (program.confidence == "exact" && !program.segments.is_empty()).then_some(program)
}

/// The text after one or more leading `nohup` words and an optional `--`.
///
/// GNU `nohup` takes only `--help` and `--version`, which run no program, so a
/// word starting with `-` after the prefix leaves nothing to read. The prefix
/// itself must be a plain word: a quoted, escaped or expanded spelling is left
/// to the floor alone.
fn program_text(text: &str) -> Option<&str> {
    let mut rest = text.trim_start();
    let mut levels = 0;
    while let Some(after) = strip_word(rest, is_nohup) {
        levels += 1;
        if levels > MAX_LEVELS {
            return None;
        }
        rest = strip_word(after, |word| word == "--").unwrap_or(after);
    }
    (levels > 0 && !rest.is_empty() && !rest.starts_with('-')).then_some(rest)
}

fn is_nohup(word: &str) -> bool {
    word.rsplit('/').next() == Some("nohup")
        && word
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'.' | b'_' | b'-'))
}

/// `text` without its first word when `accept` takes that word and blank space
/// follows it.
fn strip_word(text: &str, accept: impl Fn(&str) -> bool) -> Option<&str> {
    let end = text.find([' ', '\t'])?;
    accept(&text[..end]).then(|| text[end..].trim_start_matches([' ', '\t']))
}

#[cfg(test)]
#[path = "native_command_unmodeled_inner_tests.rs"]
mod tests;
