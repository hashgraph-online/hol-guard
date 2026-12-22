//! The floor a loop or a substitution takes once its commands are read.

use std::time::Instant;

use guard_contracts::NativeCommandObservationBatchV1;

use super::super::{rank, CompiledNativeCommandControls};
use super::pieces;
use super::uncertain::uncertain_commands;
use crate::{parse_command, CanonicalCommandV1, CommandModelRequestV1};

impl CompiledNativeCommandControls {
    /// A review for a loop or substitution the unmodeled floor refused, raised
    /// to the floor of every extension that owns one of its programs and of
    /// every rule that matches one of its commands. No evaluation error is
    /// recorded: the review is an ordinary one.
    pub(super) fn uncertain_review(
        &self,
        command: &CanonicalCommandV1,
        deadline: Option<Instant>,
        context: crate::pretool::PathContext<'_>,
        environment: Option<&guard_contracts::GuardExecutionEnvironmentV1>,
    ) -> Option<(NativeCommandObservationBatchV1, Option<&'static str>)> {
        if command.path_overridden
            || command.confidence != "uncertain"
            || self.global_block
            || self.binding.managed_revision != 0
            || self
                .binding
                .layers
                .iter()
                .any(|layer| layer.global_lockdown || layer.kind != "local-admin")
        {
            return None;
        }
        let read = uncertain_commands(&command.normalized_text)?;
        if self.external_source_names_a_program(&read.programs) {
            return None;
        }
        let mut batch = NativeCommandObservationBatchV1::default();
        let mut floor = Some("review");
        for text in &read.commands {
            if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
                return None;
            }
            let model = parse_command(&CommandModelRequestV1 {
                command: text.clone(),
                dialect: command.dialect.clone(),
                transport: command.transport.clone(),
                extraction_provenance: command.extraction_provenance.clone(),
            })
            .ok()?;
            // A command read here is one simple command, so this cannot
            // come back to this reader.
            let (mut observed, inner_floor) = self
                .observe_command(&model, deadline, context, environment)
                .ok()?;
            observed.evaluation_error = None;
            pieces::merge(&mut batch, observed);
            floor = pieces::stronger(floor, inner_floor);
        }
        for &index in self.candidate_index.extension_indices() {
            let extension = &self.program.extensions[index];
            let compatibility = super::compatibility_executables(&extension.extension_id);
            let owns = self
                .program
                .extension_names(index, compatibility)
                .as_ref()
                .is_none_or(|names| names.is_empty() || !names.is_disjoint(&read.programs));
            let owned = self.extension_floor(index);
            if owns && floor.is_none_or(|current| rank(owned) > rank(current)) {
                floor = Some(owned);
            }
        }
        Some((batch, floor))
    }
}
