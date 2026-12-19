//! Per-decision matcher execution with a shared result cache and deadline.

use super::*;

pub(super) struct Evaluation<'a> {
    pub(super) program: &'a NativeCommandProgram,
    pub(super) command: &'a CanonicalCommandV1,
    pub(super) deadline: Option<Instant>,
    pub(super) memo: NodeMemo,
}

impl Evaluation<'_> {
    pub(super) fn check_deadline(&self) -> Result<(), &'static str> {
        deadline_ok(self.deadline)
    }

    pub(super) fn evaluate(&mut self, index: usize) -> MatchResult {
        self.check_deadline()?;
        if let Some(value) = self.memo.get(index) {
            return value.clone();
        }
        let program = self.program;
        let value = match &program.nodes[index].matcher {
            Matcher::Executable(node) => self.executable(node),
            Matcher::VersionedPackageSubcommand(node) => self.versioned_package_subcommand(node),
            Matcher::Operand(matcher) => matcher
                .match_segments_with_deadline(self.command, self.deadline)
                .map(Arc::from),
            Matcher::Structured(matcher) => matcher
                .match_segments_with_deadline(self.command, self.deadline)
                .map(Arc::from),
            Matcher::CommonCli(matcher) => matcher.match_segments(self.command).map(Arc::from),
            Matcher::Database(matcher) => matcher
                .match_segments_with_deadline(self.command, self.deadline)
                .map(Arc::from),
            Matcher::Specialized(matcher) => matcher
                .match_segments_with_deadline(self.command, self.deadline)
                .map(Arc::from),
            Matcher::Arguments(node) => {
                let empty = BTreeSet::new();
                let mut evidence = Vec::new();
                for (index, segment) in self.command.segments.iter().enumerate() {
                    if executable_matches(segment, &node.executables) {
                        let arguments = segment
                            .arguments
                            .iter()
                            .map(|value| lowercase_for_ascii_comparison(value))
                            .collect::<Vec<_>>();
                        if node.required_arguments.is_subset(
                            &argument_semantics(&arguments, &empty, &BTreeSet::new()).present_flags,
                        ) {
                            evidence.push(index);
                        }
                    }
                }
                Ok(Arc::from(evidence))
            }
            Matcher::Any(children) | Matcher::All(children) => {
                let require_all = matches!(&program.nodes[index].matcher, Matcher::All(_));
                let mut evidence = Vec::new();
                for child in children {
                    let values = self.evaluate(*child)?;
                    if require_all && values.is_empty() {
                        evidence.clear();
                        break;
                    }
                    if evidence.len().saturating_add(values.len())
                        > MAX_NATIVE_COMMAND_EVIDENCE_ITEMS
                    {
                        return Err("native_command_evidence_limit_exceeded");
                    }
                    evidence.extend_from_slice(&values);
                }
                Ok(Arc::from(evidence))
            }
            Matcher::Pipeline(producer, consumer) => {
                let producer = self.pipeline_side(*producer)?;
                let consumer = self.pipeline_side(*consumer)?;
                let mut evidence = Vec::new();
                'pairs: for first in producer.iter() {
                    for second in consumer.iter() {
                        let before = &self.command.segments[*first];
                        let after = &self.command.segments[*second];
                        if *second == *first + 1
                            && before.execution_context == after.execution_context
                            && after.pipeline_index == before.pipeline_index + 1
                        {
                            evidence.extend([*first, *second]);
                            break 'pairs;
                        }
                    }
                }
                Ok(Arc::from(evidence))
            }
        };
        self.check_deadline()?;
        self.memo.insert(index, value.clone())?;
        value
    }

    /// The segments that can stand on one side of a pipe. Each side is a
    /// single segment, so an `all.v1` side keeps only the segments every
    /// child matched. Its ordinary evidence lists each child's segments
    /// across the whole command, which paired a pipe with a segment that
    /// failed a child: in `echo a | ssh -n web-1; echo b | ssh web-2` a
    /// consumer of "ssh, and a client that reads its input" took `ssh -n`
    /// from the first child and reported that harmless pipe as evidence.
    fn pipeline_side(&mut self, index: usize) -> MatchResult {
        let program = self.program;
        let Matcher::All(children) = &program.nodes[index].matcher else {
            return self.evaluate(index);
        };
        let mut shared: Option<BTreeSet<usize>> = None;
        for child in children {
            let values: BTreeSet<usize> = self.pipeline_side(*child)?.iter().copied().collect();
            let kept = match shared {
                None => values,
                Some(previous) => previous.intersection(&values).copied().collect(),
            };
            let empty = kept.is_empty();
            shared = Some(kept);
            if empty {
                break;
            }
        }
        Ok(Arc::from(
            shared.unwrap_or_default().into_iter().collect::<Vec<_>>(),
        ))
    }

    fn executable(&self, node: &ExecutableNode) -> MatchResult {
        executable_evidence(node, self.command, self.deadline)
    }

    /// Matches a launcher executable, a package token, and a fixed
    /// subcommand suffix, tolerating an npm-style `@<version-or-tag>` suffix
    /// on the package token, and a pip-style `==<version>` pin when the
    /// launcher is `uvx`, `uv tool run`, or `pipx run`. The launcher and the
    /// target CLI have separate option terminators. A target terminator in
    /// the path must still apply to flags checked in the suffix.
    fn versioned_package_subcommand(&self, node: &VersionedPackageSubcommandNode) -> MatchResult {
        let mut prefix: Vec<String> =
            Vec::with_capacity(node.leading_subcommands.len() + 1 + node.subcommands.len());
        prefix.extend(node.leading_subcommands.iter().cloned());
        prefix.push(node.package.clone());
        prefix.extend(node.subcommands.iter().cloned());
        let package_index = node.leading_subcommands.len();
        let mut evidence = Vec::new();
        for (index, segment) in self.command.segments.iter().enumerate() {
            self.check_deadline()?;
            if !executable_matches(segment, &node.executables) {
                continue;
            }
            let arguments: Vec<_> = segment
                .arguments
                .iter()
                .map(|value| lowercase_for_ascii_comparison(value))
                .collect();
            let mut argument_index = 0;
            let mut prefix_index = 0;
            let mut options_ended = false;
            while argument_index < arguments.len() && prefix_index < prefix.len() {
                let argument = &arguments[argument_index];
                let expected = &prefix[prefix_index];
                let after_package = prefix_index > package_index;
                if !options_ended {
                    if argument == "--" {
                        options_ended = true;
                        if after_package && expected == "--" {
                            prefix_index += 1;
                        }
                        argument_index += 1;
                        continue;
                    }
                    let variadic_advance = if after_package {
                        variadic_option_advance(
                            &arguments[argument_index..],
                            &node.interspersed_variadic_options,
                        )
                    } else {
                        None
                    };
                    if let Some(advance) = variadic_advance.or_else(|| {
                        known_option_advance(
                            argument,
                            &node.interspersed_options_with_values,
                            &node.interspersed_flags,
                        )
                    }) {
                        argument_index += advance;
                        continue;
                    }
                }
                if after_package && options_ended && node.subcommand_flags.contains(expected) {
                    break;
                }
                let is_package = prefix_index == package_index
                    && is_versioned_package_token(
                        argument,
                        &node.package,
                        allows_python_equality_pin(node),
                    );
                if !is_package && argument != expected {
                    break;
                }
                if prefix_index == package_index {
                    // A launcher delimiter does not end the target CLI's options.
                    options_ended = false;
                }
                argument_index += 1;
                prefix_index += 1;
            }
            if prefix_index != prefix.len() {
                continue;
            }
            let flag_arguments = if options_ended {
                &[]
            } else {
                &arguments[argument_index..]
            };
            let semantics = argument_semantics(
                flag_arguments,
                &node.interspersed_options_with_values,
                &BTreeSet::new(),
            );
            if node.required_flags.is_subset(&semantics.present_flags) {
                evidence.push(index);
            }
        }
        Ok(Arc::from(evidence))
    }
}

/// `is_versioned_package_token` - whether `argument` names `package` with a
/// version suffix: npm-style `package@<version-or-tag>`, or a pip-style
/// `package==<version>` pin when `allow_equality_pin` is set. The bare
/// package name is matched separately.
pub(super) fn is_versioned_package_token(
    argument: &str,
    package: &str,
    allow_equality_pin: bool,
) -> bool {
    argument
        .strip_prefix(package)
        .is_some_and(|rest| rest.starts_with('@') || (allow_equality_pin && rest.starts_with("==")))
}

/// `allows_python_equality_pin` - whether this matcher is a Python package
/// launcher that accepts `package==version` pins: `uvx`, `uv tool run`, or
/// `pipx run`. Other launchers keep the npm `@` form only.
fn allows_python_equality_pin(node: &VersionedPackageSubcommandNode) -> bool {
    let stems: BTreeSet<&str> = node
        .executables
        .iter()
        .map(|name| {
            name.strip_suffix(".exe")
                .or_else(|| name.strip_suffix(".cmd"))
                .unwrap_or(name.as_str())
        })
        .collect();
    stems.contains("uvx")
        || (stems.contains("uv") && node.leading_subcommands == ["tool", "run"])
        || (stems.contains("pipx") && node.leading_subcommands == ["run"])
}

/// `deadline_ok` - the shared budget check, usable without an `Evaluation`.
pub(super) fn deadline_ok(deadline: Option<Instant>) -> Result<(), &'static str> {
    if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
        Err(super::NATIVE_COMMAND_DEADLINE_EXCEEDED)
    } else {
        Ok(())
    }
}

/// `executable_evidence` - the segments of a command an executable node
/// matches.
///
/// It takes the command and the deadline rather than an `Evaluation` so a
/// caller holding a single node, such as the reviewed-invocation check,
/// runs the matcher a compiled program runs.
pub(super) fn executable_evidence(
    node: &ExecutableNode,
    command: &CanonicalCommandV1,
    deadline: Option<Instant>,
) -> MatchResult {
    let contract = &node.contract;
    let mut evidence = Vec::new();
    for (index, segment) in command.segments.iter().enumerate() {
        deadline_ok(deadline)?;
        if !executable_matches(segment, &contract.executables) {
            continue;
        }
        let arguments: Vec<_> = segment
            .arguments
            .iter()
            .map(|value| lowercase_for_ascii_comparison(value))
            .collect();
        let filtered = without_options(
            &arguments,
            &contract.interspersed_options_with_values,
            &contract.interspersed_flags,
            &contract.interspersed_variadic_options,
        );
        let matched = node.paths.iter().find_map(|path| {
            let remaining = remaining_for_executable_path(contract, &arguments, &filtered, path);
            remaining
                .starts_with(path.as_slice())
                .then_some((path, remaining))
        });
        let matched = matched.or_else(|| {
            contract
                .fail_secure_unknown_options
                .then(|| {
                    node.paths.iter().find_map(|path| {
                        matches_subcommands_conservatively_with_deadline(
                            &arguments,
                            path,
                            &node.all_value_options,
                            &contract.interspersed_flags,
                            deadline,
                        )
                        .then_some((
                            path,
                            remaining_for_executable_path(contract, &arguments, &filtered, path),
                        ))
                    })
                })
                .flatten()
        });
        let Some((path, remaining)) = matched else {
            continue;
        };
        let flag_arguments = if contract.required_flags_in_all_arguments {
            arguments.as_slice()
        } else {
            remaining.get(path.len()..).unwrap_or_default()
        };
        let semantics = argument_semantics(
            flag_arguments,
            &node.all_value_options,
            &contract.inverse_flag_pairs,
        );
        let mut required_present = contract.required_flags.is_subset(&semantics.present_flags)
            && contract
                .required_option_values
                .iter()
                .all(|(option, values)| {
                    semantics
                        .option_value(option)
                        .is_some_and(|value| values.contains(value))
                });
        if required_present
            && contract.fail_secure_unknown_options
            && contract.required_flags_in_all_arguments
        {
            let mut requirements = contract.required_flags.clone();
            for (positive, negative) in &contract.inverse_flag_pairs {
                if !requirements.contains(positive) && !requirements.contains(negative) {
                    continue;
                }
                requirements.remove(positive);
                requirements.remove(negative);
                if let Some(token) = semantics.option_token(positive) {
                    requirements.insert(token.to_owned());
                }
            }
            requirements.extend(
                contract
                    .required_option_values
                    .iter()
                    .map(|(option, _)| option.clone()),
            );
            required_present = flags_present_in_all_option_parses_with_deadline(
                &arguments,
                &requirements,
                &node.all_value_options,
                &node.proof_known_flags,
                deadline,
            );
        }
        if required_present && !forbidden_flag_reached(node, &semantics) {
            evidence.push(index);
        }
    }
    Ok(Arc::from(evidence))
}

/// Whether a forbidden flag reached the program under any spelling its own
/// parser accepts.
///
/// `present_flags` alone does not answer this. An option written `--home=/x`
/// is recorded as an effective option, and its name joins `present_flags` only
/// when the assigned value reads as true, because the same set answers "was
/// this flag asked for?" for `required_flags`. A forbidden flag has the
/// opposite polarity: `--home=/x` names a different store whatever the value
/// looks like, so the effective options are read too.
///
/// Under `fail_secure_unknown_options`, an unrecognised long option that is a
/// prefix of a forbidden flag counts as that flag. Python's `argparse` accepts
/// an unambiguous abbreviation by default, so `--hom /x` reaches the program as
/// `--home /x`; matching the full spelling alone would read a command whose
/// store was redirected as one that left it alone. A prefix that the contract
/// names itself is a flag of its own, not an abbreviation, so it is left out.
fn forbidden_flag_reached(node: &ExecutableNode, semantics: &ArgumentSemantics) -> bool {
    let contract = &node.contract;
    let named = |flag: &str| {
        semantics
            .effective_options
            .iter()
            .any(|(name, _, _)| name == flag)
    };
    let abbreviated = |flag: &str| {
        contract.fail_secure_unknown_options
            && semantics.effective_options.iter().any(|(name, _, _)| {
                name.starts_with("--")
                    && name.len() > 2
                    && name.len() < flag.len()
                    && flag.starts_with(name.as_str())
                    && !node.proof_known_flags.contains(name)
                    && !node.all_value_options.contains(name)
            })
    };
    contract.forbidden_flags.iter().any(|flag| {
        let flag = flag.as_str();
        semantics.present_flags.contains(flag) || named(flag) || abbreviated(flag)
    })
}

fn remaining_for_executable_path<'a>(
    contract: &crate::executable_flag_contract::ExecutableFlagContract,
    arguments: &'a [String],
    filtered: &'a [String],
    path: &[String],
) -> &'a [String] {
    let keep_terminator = path.first().map(String::as_str) == Some("--");
    let base = if keep_terminator { arguments } else { filtered };
    if contract.allow_leading_options {
        after_leading_options(
            base,
            &contract.leading_options_with_values,
            &contract.interspersed_flags,
            keep_terminator,
        )
    } else {
        base
    }
}

fn after_leading_options<'a>(
    arguments: &'a [String],
    options: &BTreeSet<String>,
    flags: &BTreeSet<String>,
    keep_option_terminator: bool,
) -> &'a [String] {
    let mut index = 0;
    while index < arguments.len() {
        let argument = &arguments[index];
        if argument == "--" {
            return if keep_option_terminator {
                &arguments[index..]
            } else {
                &arguments[index + 1..]
            };
        }
        if !argument.starts_with('-') {
            return &arguments[index..];
        }
        index += known_option_advance(argument, options, flags).unwrap_or(1);
    }
    &[]
}

fn without_options(
    arguments: &[String],
    options: &BTreeSet<String>,
    flags: &BTreeSet<String>,
    variadic_options: &BTreeSet<String>,
) -> Vec<String> {
    if options.is_empty() && flags.is_empty() {
        return arguments.to_vec();
    }
    let mut retained = Vec::new();
    let mut index = 0;
    while index < arguments.len() {
        let argument = &arguments[index];
        if argument == "--" {
            retained.extend_from_slice(&arguments[index + 1..]);
            break;
        }
        let option_name = argument.split('=').next().unwrap_or(argument);
        if argument.starts_with("--")
            && !options.contains(option_name)
            && !flags.contains(option_name)
        {
            retained.push(argument.clone());
            index += 1;
            continue;
        }
        if let Some(advance) = variadic_option_advance(&arguments[index..], variadic_options)
            .or_else(|| known_option_advance(argument, options, flags))
        {
            index += advance;
        } else {
            retained.push(argument.clone());
            index += 1;
        }
    }
    retained
}

#[cfg(test)]
#[path = "native_command_program_evaluation_tests.rs"]
mod tests;
