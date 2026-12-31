//! Preserve complete rule and safe-variant observations with redacted evidence.

use super::*;

/// The rules a proven recoverable removal does not match.
const RECOVERABLE_REMOVAL_RULES: &[&str] = &[
    "command.filesystem.recursive-delete",
    "command.shell-mutations.destructive-shell",
];

/// The rule a proven picture of a page on this machine does not match.
const LOCAL_PICTURE_RULE: &str = "command.browser-automation.automation-cli";

impl NativeCommandProgram {
    pub fn observe(
        &self,
        command: &CanonicalCommandV1,
        active_extensions: &BTreeSet<String>,
        deadline: Option<Instant>,
    ) -> Result<NativeCommandObservationBatchV1, &'static str> {
        self.observe_with_context(
            command,
            active_extensions,
            deadline,
            crate::pretool::PathContext::default(),
        )
    }

    pub fn observe_with_context(
        &self,
        command: &CanonicalCommandV1,
        active_extensions: &BTreeSet<String>,
        deadline: Option<Instant>,
        context: crate::pretool::PathContext<'_>,
    ) -> Result<NativeCommandObservationBatchV1, &'static str> {
        self.observe_in(command, active_extensions, deadline, context, None)
    }

    /// [`Self::observe_with_context`] with the execution environment the
    /// command inherits, for proofs that run a metadata probe.
    pub(crate) fn observe_in(
        &self,
        command: &CanonicalCommandV1,
        active_extensions: &BTreeSet<String>,
        deadline: Option<Instant>,
        context: crate::pretool::PathContext<'_>,
        environment: Option<&guard_contracts::GuardExecutionEnvironmentV1>,
    ) -> Result<NativeCommandObservationBatchV1, &'static str> {
        self.observe_in_with_dispatch(
            command,
            active_extensions,
            deadline,
            context,
            environment,
            None,
        )
    }

    pub(crate) fn observe_in_with_dispatch(
        &self,
        command: &CanonicalCommandV1,
        active_extensions: &BTreeSet<String>,
        deadline: Option<Instant>,
        context: crate::pretool::PathContext<'_>,
        environment: Option<&guard_contracts::GuardExecutionEnvironmentV1>,
        dispatch: Option<&CommandCandidateIndex>,
    ) -> Result<NativeCommandObservationBatchV1, &'static str> {
        let mut compatibility = crate::command_compatibility::compatibility_observations_in(
            command,
            deadline,
            context,
            environment,
        )?;
        // A recursive removal Git can restore matches neither the recursive
        // delete rule nor the destructive-shell rule: it loses no work. The
        // proof reads an exact single `rm`, so it also settles the
        // destructive-shell rule's uncertain match.
        let recoverable = crate::pretool::recoverable_removal::exact_safe_command(
            command,
            context,
            deadline,
            environment,
        );
        if recoverable {
            compatibility
                .rule_matches
                .retain(|matched| !RECOVERABLE_REMOVAL_RULES.contains(&matched.rule_id));
        }
        // The user's own scratch file in a temporary root loses no work
        // either. That proof is per segment, so it settles both rules only
        // for the `rm` steps it covers and every other step keeps its match.
        let scratch = crate::pretool::temporary_removal_segments(command, context);
        if !scratch.is_empty() {
            compatibility.rule_matches.retain_mut(|matched| {
                if RECOVERABLE_REMOVAL_RULES.contains(&matched.rule_id) {
                    matched
                        .segment_indexes
                        .retain(|segment| !scratch.contains(segment));
                }
                !matched.segment_indexes.is_empty()
            });
        }
        let candidates = dispatch
            .map(|index| index.candidates(command))
            .unwrap_or_else(|| self.candidate_rule_indices(command));
        let mut batch = self.observe_declarative_memo(
            command,
            active_extensions,
            deadline,
            candidates,
            dispatch.map(|index| Arc::clone(&index.memo_layout)),
        )?;
        if recoverable {
            batch.observations.retain(|observation| {
                !RECOVERABLE_REMOVAL_RULES.contains(&observation.rule_id.as_str())
            });
        }
        // A picture of the session's own page opens no other page and no saved
        // sign-in, so the browser automation rule has nothing to ask about.
        // The proof reads one exact command, so it settles the whole match.
        if batch
            .observations
            .iter()
            .any(|observation| observation.rule_id == LOCAL_PICTURE_RULE)
            && crate::pretool::local_page_picture::exact_local_page_picture(command, context)
        {
            batch
                .observations
                .retain(|observation| observation.rule_id != LOCAL_PICTURE_RULE);
        }
        if !scratch.is_empty() {
            batch.observations.retain_mut(|observation| {
                if !RECOVERABLE_REMOVAL_RULES.contains(&observation.rule_id.as_str()) {
                    return true;
                }
                observation
                    .effective_segment_indexes
                    .retain(|segment| !scratch.contains(segment));
                observation
                    .matcher_evidence
                    .retain(|evidence| !scratch.contains(&evidence.segment_index));
                !observation.effective_segment_indexes.is_empty()
            });
        }
        for mut matched in compatibility.rule_matches {
            // Safe evidence is both capability- and segment-scoped. A preview
            // in one segment cannot suppress its destructive sibling, and a
            // CLI's help predicate cannot erase a separate capability whose
            // semantics deliberately still require review for trailing help.
            // An uncertain match is never suppressed: a steered segment's
            // safe-looking flags do not prove what the program will do.
            let uncertain = matched.uncertainty;
            matched.segment_indexes.retain(|segment| {
                uncertain
                    || !batch.observations.iter().any(|observation| {
                        safe_variant_covers_compatibility(matched.rule_id, &observation.rule_id)
                            && !observation.effective_segment_indexes.contains(segment)
                            && observation.safe_variants.iter().any(|variant| {
                                variant
                                    .matcher_evidence
                                    .iter()
                                    .any(|evidence| evidence.segment_index == *segment)
                            })
                    })
            });
            if matched.segment_indexes.is_empty() {
                continue;
            }
            let rule = self
                .rule_indices
                .get(matched.rule_id)
                .map(|index| &self.rules[*index])
                .filter(|rule| rule.matcher.is_none())
                .ok_or("native_command_compatibility_owner_invalid")?;
            let extension = &self.extensions[rule.extension_index];
            if !active_extensions.contains(&extension.extension_id) {
                continue;
            }
            let mut match_classes = vec!["unsafe".to_owned()];
            let uncertainty = if matched.uncertainty {
                vec!["matcher-failure".to_owned()]
            } else {
                Vec::new()
            };
            if matched.uncertainty {
                match_classes.push("uncertainty".to_owned());
            }
            batch.observations.push(NativeCommandObservationV1 {
                extension_id: extension.extension_id.clone(),
                extension_version: extension.version.clone(),
                rule_id: rule.rule_id.clone(),
                rule_version: rule.rule_version.clone(),
                match_class: if matched.uncertainty {
                    "uncertainty"
                } else {
                    "unsafe"
                }
                .into(),
                match_classes,
                matcher_evidence: redact_evidence(command, &matched.segment_indexes)?,
                safe_variants: Vec::new(),
                uncertainty_reasons: uncertainty,
                effective_segment_indexes: matched.segment_indexes,
            });
        }
        for matched in compatibility.permission_matches {
            let extension = self
                .extensions
                .iter()
                .find(|extension| {
                    extension
                        .permissions
                        .iter()
                        .any(|permission| permission.permission_id == matched.permission_id)
                })
                .ok_or("native_command_compatibility_permission_invalid")?;
            if !active_extensions.contains(&extension.extension_id) {
                continue;
            }
            batch
                .permission_observations
                .push(NativeCommandPermissionObservationV1 {
                    mcp_tool: None,
                    extension_id: extension.extension_id.clone(),
                    permission_id: matched.permission_id.to_owned(),
                    matcher_evidence: redact_evidence(command, &matched.segment_indexes)?,
                    uncertainty_reasons: if matched.uncertainty {
                        vec!["matcher-failure".to_owned()]
                    } else {
                        Vec::new()
                    },
                });
        }
        batch
            .observations
            .sort_by_key(|observation| self.rule_indices[&observation.rule_id]);
        let evidence_count = batch
            .observations
            .iter()
            .map(|observation| {
                observation.matcher_evidence.len()
                    + observation
                        .safe_variants
                        .iter()
                        .map(|variant| variant.matcher_evidence.len())
                        .sum::<usize>()
            })
            .sum::<usize>()
            + batch
                .permission_observations
                .iter()
                .map(|observation| observation.matcher_evidence.len())
                .sum::<usize>();
        if evidence_count > MAX_NATIVE_COMMAND_EVIDENCE_ITEMS
            || batch.observations.len() + batch.permission_observations.len()
                > MAX_NATIVE_COMMAND_OBSERVATIONS
        {
            return Err("native_command_evidence_limit_exceeded");
        }
        if deadline.is_some_and(|limit| Instant::now() >= limit) {
            return Err(super::NATIVE_COMMAND_DEADLINE_EXCEEDED);
        }
        Ok(batch)
    }

    pub(super) fn observe_declarative(
        &self,
        command: &CanonicalCommandV1,
        active_extensions: &BTreeSet<String>,
        deadline: Option<Instant>,
    ) -> Result<NativeCommandObservationBatchV1, &'static str> {
        self.observe_declarative_selected(
            command,
            active_extensions,
            deadline,
            self.candidate_rule_indices(command),
        )
    }

    pub(super) fn observe_declarative_selected(
        &self,
        command: &CanonicalCommandV1,
        active_extensions: &BTreeSet<String>,
        deadline: Option<Instant>,
        candidates: impl IntoIterator<Item = usize>,
    ) -> Result<NativeCommandObservationBatchV1, &'static str> {
        self.observe_declarative_memo(command, active_extensions, deadline, candidates, None)
    }

    pub(super) fn observe_declarative_memo(
        &self,
        command: &CanonicalCommandV1,
        active_extensions: &BTreeSet<String>,
        deadline: Option<Instant>,
        candidates: impl IntoIterator<Item = usize>,
        layout: Option<Arc<MemoLayout>>,
    ) -> Result<NativeCommandObservationBatchV1, &'static str> {
        let mut state = Evaluation {
            program: self,
            command,
            deadline,
            memo: NodeMemo::new(layout),
        };
        let mut observations = Vec::new();
        let mut evidence_items = 0usize;
        let mut considered = 0usize;
        let mut evaluated = 0usize;
        for index in candidates {
            state.check_deadline()?;
            considered += 1;
            let rule = &self.rules[index];
            let extension = &self.extensions[rule.extension_index];
            if !active_extensions.contains(&extension.extension_id) {
                continue;
            }
            let Some(matcher) = rule.matcher else {
                continue;
            };
            evaluated += 1;
            let mut uncertainty = Vec::new();
            let base = match state.evaluate(matcher) {
                Ok(indices) => indices,
                Err(_) => {
                    uncertainty.push("matcher-failure".to_owned());
                    Arc::from([])
                }
            };
            if base.is_empty() && uncertainty.is_empty() {
                continue;
            }
            let mut variants = Vec::new();
            let mut safe_indexes = BTreeSet::new();
            let mut safe_failure = false;
            if !base.is_empty() {
                for (variant_id, matcher) in &rule.variants {
                    match state.evaluate(*matcher) {
                        Ok(indices) if !indices.is_empty() => {
                            safe_indexes.extend(indices.iter().copied());
                            evidence_items = evidence_items.saturating_add(indices.len());
                            if evidence_items > MAX_NATIVE_COMMAND_EVIDENCE_ITEMS {
                                return Err("native_command_evidence_limit_exceeded");
                            }
                            variants.push(NativeSafeVariantObservationV1 {
                                match_class: "safe-variant".to_owned(),
                                variant_id: variant_id.clone(),
                                matcher_evidence: redact_evidence(command, &indices)?,
                            });
                        }
                        Ok(_) => (),
                        Err(_) => safe_failure = true,
                    }
                }
            }
            if safe_failure && base.iter().any(|index| !safe_indexes.contains(index)) {
                uncertainty.push("matcher-failure".to_owned());
            }
            evidence_items = evidence_items.saturating_add(base.len());
            if evidence_items > MAX_NATIVE_COMMAND_EVIDENCE_ITEMS
                || observations.len() >= MAX_NATIVE_COMMAND_OBSERVATIONS
            {
                return Err("native_command_evidence_limit_exceeded");
            }
            let mut match_classes = if base.is_empty() {
                Vec::new()
            } else {
                vec!["unsafe".to_owned()]
            };
            if !uncertainty.is_empty() {
                match_classes.push("uncertainty".to_owned());
            }
            observations.push(NativeCommandObservationV1 {
                extension_id: extension.extension_id.clone(),
                extension_version: extension.version.clone(),
                rule_id: rule.rule_id.clone(),
                rule_version: rule.rule_version.clone(),
                match_class: if uncertainty.is_empty() {
                    "unsafe"
                } else {
                    "uncertainty"
                }
                .to_owned(),
                match_classes,
                matcher_evidence: redact_evidence(command, &base)?,
                safe_variants: variants,
                uncertainty_reasons: uncertainty,
                effective_segment_indexes: base
                    .iter()
                    .filter(|index| !safe_indexes.contains(index))
                    .copied()
                    .collect(),
            });
        }
        state.check_deadline()?;
        super::work_stats::record_pass(considered, evaluated);
        Ok(NativeCommandObservationBatchV1 {
            observations,
            ..Default::default()
        })
    }
}

fn safe_variant_covers_compatibility(compatibility: &str, declarative: &str) -> bool {
    match compatibility {
        "command.git.push" => declarative == "command.git.force-push",
        "command.container-runtime.docker-sensitive" => {
            declarative.starts_with("command.container-runtime.")
        }
        "command.kubernetes-secrets.secret-read" => {
            declarative.starts_with("command.kubernetes-operations.")
        }
        _ => false,
    }
}

fn redact_evidence(
    command: &CanonicalCommandV1,
    indices: &[usize],
) -> Result<Vec<NativeMatcherEvidenceV1>, &'static str> {
    indices
        .iter()
        .map(|index| {
            let segment = command
                .segments
                .get(*index)
                .ok_or("native_command_evidence_index_invalid")?;
            let executable = segment
                .executable
                .as_deref()
                .map(basename)
                .filter(|value| {
                    !value.is_empty()
                        && value.len() <= 128
                        && value.as_bytes()[0].is_ascii_alphanumeric()
                        && value.bytes().all(|byte| {
                            byte.is_ascii_alphanumeric()
                                || matches!(byte, b'.' | b'_' | b'+' | b'-')
                        })
                })
                .map(ToOwned::to_owned);
            Ok(NativeMatcherEvidenceV1 {
                segment_index: *index,
                executable,
                detail: MATCH_DETAIL.to_owned(),
            })
        })
        .collect()
}
