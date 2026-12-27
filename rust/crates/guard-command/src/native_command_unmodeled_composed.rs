//! A review for two small shapes no other reader here covers: Python by path
//! with its program in a heredoc, and a shell behind a launcher with its
//! script in quotes.
//!
//! `/opt/sample/bin/python - <<'EOF'` and `timeout 5 bash -c 'echo ok'` show
//! everything they run, but failed their evaluation and were blocked with no
//! approval to give. This reader takes such a text apart until only simple
//! commands are left. The text reaches a review when each of them is on a
//! short list and the evaluator, asked about that command alone, blocks
//! nothing in it.
//!
//! Only literal text is read. A variable, a substitution, an assignment, a
//! function, a loop over words, a group or a write to a file leaves the text
//! with its failure, so no path and no program is assembled out of sight and
//! no name is redefined. The outcome is never less than a review and rises to
//! the strongest floor of every extension that owns a program the text names.

use std::time::Instant;

use super::nested::LEADING_WORDS;
use super::{rank, CompiledNativeCommandControls};
use crate::data_flow::split_top_level_commands;
use crate::CanonicalCommandV1;
use guard_contracts::NativeCommandObservationBatchV1;

#[path = "native_command_unmodeled_composed_launch.rs"]
mod launch;

/// Commands read before the text is left with its failure.
const MAX_COMMANDS: usize = 32;

/// Stands in for the body of a heredoc whose text the shell does not expand.
const BODY: &str = "guard_heredoc_body";

/// Words that end a compound command.
const CLOSERS: &[&str] = &["done", "fi"];

impl CompiledNativeCommandControls {
    /// The floor of `command` read command by command, or `None` when one of
    /// them has no floor of its own.
    pub(super) fn composed_floor(
        &self,
        command: &CanonicalCommandV1,
        deadline: Option<Instant>,
        context: crate::pretool::PathContext<'_>,
        environment: Option<&guard_contracts::GuardExecutionEnvironmentV1>,
    ) -> Option<&'static str> {
        if command.path_overridden || self.binding_settles_failures() {
            return None;
        }
        let text = &command.normalized_text;
        let named = super::named_words(text);
        if self.external_source_names_a_program(&named) {
            return None;
        }
        let mut reading = Reading::default();
        reading.script(text)?;
        // A shell behind a launcher shows its script to nobody but this
        // reader, so a program an extension owns keeps the failure there.
        if !reading.covered
            || reading
                .launched
                .iter()
                .any(|script| self.owned_program(&super::named_words(script)))
        {
            return None;
        }
        // Such a script can put a program's name together from pieces, so
        // while the user has any extension turned off its failure stands, as
        // it does for every other reader of a launched script.
        if !reading.launched.is_empty()
            && (0..self.program.extensions.len()).any(|index| self.disabled_by_the_user(index))
        {
            return None;
        }
        for text in &reading.commands {
            if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
                return None;
            }
            let model = super::inner::model_of(command, text)?;
            if model.path_overridden {
                return None;
            }
            let batch = self
                .program
                .observe_in_with_dispatch(
                    &model,
                    &self.active_extensions,
                    deadline,
                    context,
                    environment,
                    Some(&self.candidate_index),
                )
                .ok()?;
            // What the rules decide about this command alone holds for the
            // whole text: a block keeps the failure.
            if batch.evaluation_error.is_some() || rank(self.batch_floor(&batch)) > rank("review") {
                return None;
            }
        }
        Some(self.owners_floor(&named))
    }

    /// The strongest action the rules in `batch` ask for, read the way the
    /// decision on a whole command reads them.
    pub(super) fn batch_floor(&self, batch: &NativeCommandObservationBatchV1) -> &'static str {
        let rules = batch.observations.iter().flat_map(|observation| {
            let uncertain = !observation.uncertainty_reasons.is_empty();
            let effective = !observation.effective_segment_indexes.is_empty();
            let refused = self.blocked_extensions.contains(&observation.extension_id)
                || effective
                    && self
                        .rule_indices
                        .get(&observation.rule_id)
                        .is_none_or(|index| {
                            self.blocked_permissions
                                .contains(&self.program.rules[*index].permission_id)
                        });
            [
                refused.then_some("block"),
                (uncertain || effective)
                    .then(|| self.uncertain_candidate(&observation.rule_id))
                    .flatten(),
            ]
        });
        let permissions = batch.permission_observations.iter().map(|observation| {
            (!observation.uncertainty_reasons.is_empty()
                || self.blocked_extensions.contains(&observation.extension_id)
                || self
                    .blocked_permissions
                    .contains(&observation.permission_id))
            .then_some("block")
        });
        rules
            .chain(permissions)
            .flatten()
            .max_by_key(|floor| rank(floor))
            .unwrap_or("review")
    }
}

/// The simple commands of a text, as far as it has been taken apart.
#[derive(Default)]
struct Reading {
    commands: Vec<String>,
    /// The scripts shells behind a launcher run.
    launched: Vec<String>,
    /// Whether one of the two shapes this reader is for was found.
    covered: bool,
}

impl Reading {
    /// Every statement of `text`, or `None` when one cannot be taken apart.
    fn script(&mut self, text: &str) -> Option<()> {
        if !text.contains("<<") && !literal(text) {
            return None;
        }
        let pieces = super::pieces::top_level_pieces(text);
        (!pieces.is_empty()).then_some(())?;
        for piece in &pieces {
            if super::pieces::logical_line(piece)?.opens_a_heredoc() {
                self.heredoc(piece)?;
            } else {
                self.statement(piece)?;
            }
        }
        (self.commands.len() <= MAX_COMMANDS).then_some(())
    }

    /// The commands on the line that opens a heredoc. Only a body the shell
    /// hands over as it is written is read: a quoted delimiter, or a body with
    /// nothing to expand.
    fn heredoc(&mut self, piece: &str) -> Option<()> {
        let heredoc = super::heredoc::first_heredoc(piece)?;
        if !heredoc.quoted && heredoc.body.contains(['$', '`', '\\']) {
            return None;
        }
        let body: Vec<&str> = heredoc.body.split('\n').collect();
        if !super::shapes::python_reads_as_spelled(&body) {
            return None;
        }
        let line = format!("{}< {BODY}{}", heredoc.before, heredoc.trailing);
        if !literal(&line) {
            return None;
        }
        split_top_level_commands(&line)
            .iter()
            .try_for_each(|statement| self.statement(statement))
    }

    fn statement(&mut self, piece: &str) -> Option<()> {
        if !literal(piece) {
            return None;
        }
        let mut text = piece.trim();
        loop {
            let end = text.find(char::is_whitespace).unwrap_or(text.len());
            let (word, rest) = text.split_at(end);
            if word.is_empty() || CLOSERS.contains(&word) && rest.trim().is_empty() {
                return Some(());
            }
            if !LEADING_WORDS.contains(&word) || word == "coproc" {
                break;
            }
            text = rest.trim_start();
        }
        match launch::launch(text)? {
            launch::Launch::Command(command) => self.commands.push(command),
            launch::Launch::Script(script) => {
                self.covered = true;
                // One launcher deep: a script with another in it is not small.
                (self.launched.is_empty() && !script.contains("<<")).then_some(())?;
                self.launched.push(script.clone());
                self.script(&script)?;
            }
            launch::Launch::Python => self.covered = true,
        }
        Some(())
    }
}

/// Whether the shell runs `text` as it is written: nothing outside single
/// quotes expands, escapes, groups, comments or defines, and every quote
/// closes.
fn literal(text: &str) -> bool {
    let (mut single, mut double) = (false, false);
    let mut previous = ' ';
    for next in text.chars() {
        match next {
            '\'' if !double => single = !single,
            _ if single => {}
            '$' | '`' | '\\' => return false,
            '"' => double = !double,
            _ if double => {}
            '(' | ')' | '{' | '}' => return false,
            '#' if previous.is_whitespace() || ";&|".contains(previous) => return false,
            _ => {}
        }
        previous = next;
    }
    !single && !double && !text.contains("<<<")
}
