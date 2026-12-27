//! Compiled counterparts of the three reviewed database command grammars.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;

use serde::Deserialize;
use serde_json::Value;

use crate::command_ascii_comparison::lowercase_for_ascii_comparison;
use crate::command_option_parsing::{python_is_alphanumeric, python_is_whitespace};
use crate::command_structured_matchers::{
    check_deadline, leading_flags_and_operands, normalize_lower_set, normalize_option_set,
    present_flags, python_trim, segment_matches_executable,
};
use crate::{
    CanonicalCommandV1, CommandSegmentV1, MAX_COMMAND_BYTES, MAX_COMMAND_SEGMENTS,
    MAX_COMMAND_TOKENS,
};

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ArgumentCommandConfig {
    executables: BTreeSet<String>,
    command: String,
    minimum_abbreviation_length: usize,
    #[serde(default)]
    minimum_position: usize,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CommandSequenceConfig {
    executables: BTreeSet<String>,
    command_arities: Vec<(String, usize)>,
    target_commands: BTreeSet<String>,
    #[serde(default)]
    options_with_values: BTreeSet<String>,
    #[serde(default)]
    forbidden_flags: BTreeSet<String>,
    #[serde(default)]
    ignore_forbidden_flags_after_delimiter: bool,
    #[serde(default)]
    required_delimiter_positions: Vec<usize>,
    #[serde(default)]
    non_ascii_operands_are_data: bool,
    #[serde(skip)]
    arities: BTreeMap<String, usize>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct LeadingSubcommandConfig {
    executables: BTreeSet<String>,
    subcommands: Vec<String>,
    #[serde(default)]
    options_with_values: BTreeSet<String>,
    #[serde(default)]
    forbidden_flags: BTreeSet<String>,
    #[serde(default)]
    required_flags_anywhere: BTreeSet<String>,
    #[serde(default)]
    interleaved_options_with_values: BTreeSet<String>,
    #[serde(default)]
    forbidden_flags_before_delimiter: BTreeSet<String>,
    /// When set, an option that this rule does not name misses the rule.
    /// Omitted or false keeps the historical match so existing sources stay stable.
    #[serde(default)]
    fail_secure_unknown_options: bool,
}

#[derive(Debug, Clone)]
pub(crate) enum DatabaseMatcher {
    ArgumentCommand(ArgumentCommandConfig),
    CommandSequence(CommandSequenceConfig),
    LeadingSubcommand(LeadingSubcommandConfig),
}

impl DatabaseMatcher {
    pub(crate) fn from_config(op: &str, config: Value) -> Result<Self, &'static str> {
        let invalid = |_| "invalid_database_matcher_config";
        match op {
            "argument-command.v1" => {
                let mut config: ArgumentCommandConfig =
                    serde_json::from_value(config).map_err(invalid)?;
                config.executables = normalize_lower_set(config.executables)?;
                config.command = ascii_lower(python_trim(&config.command))?;
                if config.executables.is_empty()
                    || config.command.is_empty()
                    || config.minimum_abbreviation_length == 0
                    || config.minimum_abbreviation_length > config.command.len()
                {
                    return Err("invalid_database_matcher_config");
                }
                Ok(Self::ArgumentCommand(config))
            }
            "command-sequence.v1" => {
                let mut config: CommandSequenceConfig =
                    serde_json::from_value(config).map_err(invalid)?;
                config.executables = normalize_lower_set(config.executables)?;
                config.command_arities = config
                    .command_arities
                    .into_iter()
                    .map(|(name, arity)| Ok((ascii_lower(python_trim(&name))?, arity)))
                    .collect::<Result<_, &'static str>>()?;
                config.target_commands = normalize_lower_set(config.target_commands)?;
                config.options_with_values = normalize_option_set(config.options_with_values)?;
                config.forbidden_flags = normalize_option_set(config.forbidden_flags)?;
                config.arities = config.command_arities.iter().cloned().collect();
                if config.executables.is_empty()
                    || config.arities.is_empty()
                    || config.target_commands.is_empty()
                    || config.arities.len() != config.command_arities.len()
                    || !config
                        .target_commands
                        .iter()
                        .all(|target| config.arities.contains_key(target))
                {
                    return Err("invalid_database_matcher_config");
                }
                Ok(Self::CommandSequence(config))
            }
            "leading-subcommand.v1" => {
                let mut config: LeadingSubcommandConfig =
                    serde_json::from_value(config).map_err(invalid)?;
                config.executables = normalize_lower_set(config.executables)?;
                config.subcommands = config
                    .subcommands
                    .into_iter()
                    .filter(|value| !python_trim(value).is_empty())
                    .map(|value| ascii_lower(python_trim(&value)))
                    .collect::<Result<_, _>>()?;
                config.options_with_values = normalize_option_set(config.options_with_values)?;
                config.forbidden_flags = normalize_option_set(config.forbidden_flags)?;
                config.required_flags_anywhere =
                    normalize_lower_set(config.required_flags_anywhere)?;
                config.interleaved_options_with_values =
                    normalize_option_set(config.interleaved_options_with_values)?;
                config.forbidden_flags_before_delimiter =
                    normalize_option_set(config.forbidden_flags_before_delimiter)?;
                if config.executables.is_empty() || config.subcommands.is_empty() {
                    return Err("invalid_database_matcher_config");
                }
                Ok(Self::LeadingSubcommand(config))
            }
            _ => Err("unsupported_database_matcher"),
        }
    }

    #[cfg(test)]
    pub(crate) fn match_segments(
        &self,
        command: &CanonicalCommandV1,
    ) -> Result<Vec<usize>, &'static str> {
        self.match_segments_with_deadline(command, None)
    }

    pub(crate) fn match_segments_with_deadline(
        &self,
        command: &CanonicalCommandV1,
        deadline: Option<Instant>,
    ) -> Result<Vec<usize>, &'static str> {
        check_deadline(deadline)?;
        check_command_bounds(command)?;
        if command.confidence != "exact" {
            return Err("database_command_uncertain");
        }
        let mut matches = Vec::new();
        for (index, segment) in command.segments.iter().enumerate() {
            check_deadline(deadline)?;
            let matched = match self {
                Self::ArgumentCommand(config) => config.matches(segment, deadline)?,
                Self::CommandSequence(config) => config.matches(segment, deadline)?,
                Self::LeadingSubcommand(config) => config.matches(segment, deadline)?,
            };
            check_deadline(deadline)?;
            if matched {
                matches.push(index);
            }
        }
        check_deadline(deadline)?;
        Ok(matches)
    }
}

impl ArgumentCommandConfig {
    fn matches(
        &self,
        segment: &CommandSegmentV1,
        deadline: Option<Instant>,
    ) -> Result<bool, &'static str> {
        if !segment_matches_executable(segment, &self.executables)? {
            return Ok(false);
        }
        for argument in segment.arguments.iter().skip(self.minimum_position) {
            check_deadline(deadline)?;
            let argument = python_trim(argument);
            let Some(position) = argument.find(python_is_whitespace) else {
                continue;
            };
            if argument[position..]
                .trim_start_matches(python_is_whitespace)
                .is_empty()
            {
                continue;
            }
            let token = ascii_lower(&argument[..position])?;
            if token.len() >= self.minimum_abbreviation_length && self.command.starts_with(&token) {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

impl CommandSequenceConfig {
    fn matches(
        &self,
        segment: &CommandSegmentV1,
        deadline: Option<Instant>,
    ) -> Result<bool, &'static str> {
        if !segment_matches_executable(segment, &self.executables)? {
            return Ok(false);
        }
        let arguments = if self.ignore_forbidden_flags_after_delimiter {
            segment
                .arguments
                .iter()
                .take_while(|argument| argument.as_str() != "--")
                .collect::<Vec<_>>()
        } else {
            segment.arguments.iter().collect::<Vec<_>>()
        };
        for argument in arguments {
            if self.forbidden_flags.contains(&normalize_option_token(
                argument.split('=').next().unwrap_or(""),
            )?) {
                return Ok(false);
            }
        }
        let (_, operands) =
            leading_flags_and_operands(&segment.arguments, &self.options_with_values)?;
        if !self.required_delimiter_positions.is_empty()
            && !self
                .required_delimiter_positions
                .iter()
                .any(|position| operands.get(*position).map(String::as_str) == Some("--"))
        {
            return Ok(false);
        }
        let mut position = 0usize;
        while let Some(argument) = operands.get(position) {
            check_deadline(deadline)?;
            let token = if self.non_ascii_operands_are_data {
                lowercase_for_ascii_comparison(python_trim(argument))
            } else {
                ascii_lower(python_trim(argument))?
            };
            let mut candidates = self
                .arities
                .iter()
                .filter(|(name, _)| name.starts_with(&token));
            let Some((resolved, arity)) = candidates.next() else {
                break;
            };
            if candidates.next().is_some() {
                break;
            }
            if self.target_commands.contains(resolved) {
                return Ok(true);
            }
            position = position.saturating_add(1).saturating_add(*arity);
        }
        Ok(false)
    }
}

impl LeadingSubcommandConfig {
    fn matches(
        &self,
        segment: &CommandSegmentV1,
        deadline: Option<Instant>,
    ) -> Result<bool, &'static str> {
        if !segment_matches_executable(segment, &self.executables)? {
            return Ok(false);
        }
        if self.has_unknown_option(&segment.arguments)? {
            return Ok(false);
        }
        let (flags, operands) =
            leading_flags_and_operands(&segment.arguments, &self.options_with_values)?;
        if !self.forbidden_flags.is_disjoint(&flags)
            || self.exits_before_execution(&segment.arguments)?
        {
            return Ok(false);
        }
        let mut position = 0usize;
        for expected in &self.subcommands {
            check_deadline(deadline)?;
            while let Some(token) = operands.get(position) {
                if !token.starts_with('-')
                    || token == "-"
                    || !self
                        .interleaved_options_with_values
                        .contains(&normalize_option_token(
                            token.split('=').next().unwrap_or(""),
                        )?)
                {
                    break;
                }
                position += if token.contains('=') { 1 } else { 2 };
            }
            let Some(token) = operands.get(position) else {
                return Ok(false);
            };
            if &ascii_lower(token)? != expected {
                return Ok(false);
            }
            position += 1;
        }
        if self.required_flags_anywhere.is_empty() {
            return Ok(true);
        }
        let lowered = segment
            .arguments
            .iter()
            .map(|value| ascii_lower(value))
            .collect::<Result<Vec<_>, _>>()?;
        let flags = present_flags(&lowered, &self.options_with_values);
        Ok(self.required_flags_anywhere.is_subset(&flags))
    }

    fn exits_before_execution(&self, arguments: &[String]) -> Result<bool, &'static str> {
        if self.forbidden_flags_before_delimiter.is_empty() {
            return Ok(false);
        }
        for argument in arguments {
            if argument == "--" {
                return Ok(false);
            }
            if !argument.starts_with('-') || argument == "-" {
                continue;
            }
            if self
                .forbidden_flags_before_delimiter
                .contains(&normalize_option_token(
                    argument.split('=').next().unwrap_or(""),
                )?)
            {
                return Ok(true);
            }
            if !argument.starts_with("--") && argument.chars().nth(2).is_some() {
                for character in argument[1..].chars() {
                    if !python_is_alphanumeric(character) {
                        break;
                    }
                    if self
                        .forbidden_flags_before_delimiter
                        .contains(&format!("-{character}"))
                    {
                        return Ok(true);
                    }
                }
            }
        }
        Ok(false)
    }

    fn known_option(&self, name: &str) -> bool {
        self.options_with_values.contains(name)
            || self.interleaved_options_with_values.contains(name)
            || self.forbidden_flags.contains(name)
            || self.forbidden_flags_before_delimiter.contains(name)
            || self
                .required_flags_anywhere
                .contains(&name.to_ascii_lowercase())
    }

    fn option_takes_value(&self, name: &str) -> bool {
        self.options_with_values.contains(name)
            || self.interleaved_options_with_values.contains(name)
    }

    /// An option token is unknown when it is not one of the rule's named sets.
    /// Value options consume the next argument, or an attached `=` / clustered
    /// short value, so that value is not itself an option. `--` ends the walk.
    fn has_unknown_option(&self, arguments: &[String]) -> Result<bool, &'static str> {
        if !self.fail_secure_unknown_options {
            return Ok(false);
        }
        let mut index = 0;
        while index < arguments.len() {
            let argument = &arguments[index];
            if argument == "--" {
                break;
            }
            if !argument.starts_with('-') || argument == "-" {
                index += 1;
                continue;
            }
            let option_name = normalize_option_token(argument.split('=').next().unwrap_or(""))?;
            let has_cluster = !argument.starts_with("--") && argument.chars().nth(2).is_some();
            let mut names = Vec::new();
            let mut takes_value = false;
            let mut attached = false;
            if has_cluster {
                let mut consumed = 1usize;
                for (offset, character) in argument.char_indices().skip(1) {
                    if !python_is_alphanumeric(character) {
                        break;
                    }
                    let flag = format!("-{character}");
                    names.push(flag.clone());
                    consumed = offset + character.len_utf8();
                    if self.option_takes_value(&flag) {
                        takes_value = true;
                        attached = consumed < argument.len();
                        consumed = argument.len();
                        break;
                    }
                }
                // A suffix after a non-value short flag, such as `-h:bogus`, is
                // not one of the named options.
                if consumed < argument.len() {
                    return Ok(true);
                }
            } else {
                takes_value = self.option_takes_value(&option_name);
                attached = argument.contains('=');
                names.push(option_name);
            }
            if names.is_empty() || names.iter().any(|name| !self.known_option(name)) {
                return Ok(true);
            }
            if takes_value && !attached {
                index += 1;
            }
            index += 1;
        }
        Ok(false)
    }
}

pub(crate) fn ascii_lower(value: &str) -> Result<String, &'static str> {
    if !value.is_ascii() {
        return Err("unsupported_unicode_case_mapping");
    }
    Ok(value.to_ascii_lowercase())
}

fn normalize_option_token(value: &str) -> Result<String, &'static str> {
    let value = python_trim(value);
    if value.starts_with("--") {
        ascii_lower(value)
    } else {
        Ok(value.to_owned())
    }
}

pub(crate) fn check_command_bounds(command: &CanonicalCommandV1) -> Result<(), &'static str> {
    if command.segments.len() > MAX_COMMAND_SEGMENTS
        || command.normalized_text.len() > MAX_COMMAND_BYTES
    {
        return Err("native_matcher_command_limit_exceeded");
    }
    let mut tokens = 0usize;
    let mut bytes = 0usize;
    for segment in &command.segments {
        tokens = tokens
            .saturating_add(segment.arguments.len())
            .saturating_add(usize::from(segment.executable.is_some()));
        bytes = bytes.saturating_add(segment.executable.as_ref().map_or(0, String::len));
        for argument in &segment.arguments {
            bytes = bytes.saturating_add(argument.len());
        }
        if tokens > MAX_COMMAND_TOKENS || bytes > MAX_COMMAND_BYTES {
            return Err("native_matcher_command_limit_exceeded");
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "command_database_matcher_fail_secure_tests.rs"]
mod fail_secure_tests;
