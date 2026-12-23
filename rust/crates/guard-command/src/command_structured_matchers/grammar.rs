//! Distinct Python option grammars used by the specialized matchers.

use std::borrow::Cow;
use std::collections::BTreeSet;

use crate::command_option_parsing::{python_is_alphanumeric, python_is_whitespace};
use crate::CommandSegmentV1;

use super::{lowercase, normalize_option_token, python_trim};

/// The arguments a program receives, without the shell's own words.
///
/// The parser keeps a stream join such as `2>&1` and an escaped line break among
/// the arguments, where each would count as an operand. Only a join written with
/// a quote or an escape is a real argument. A blank line in front of a word names
/// no option or operand, whoever wrote it.
pub(crate) fn received_arguments(segment: &CommandSegmentV1) -> Cow<'_, [String]> {
    let words = || segment.arguments.iter().map(|word| unbroken(word));
    let joins = words().filter(|word| joins_streams(word)).count();
    if joins == 0 && !segment.arguments.iter().any(|word| word.starts_with('\n')) {
        return Cow::Borrowed(&segment.arguments);
    }
    // A text whose words do not line up with the arguments proves no join real.
    let mut written = joins_written_as_text(&segment.text);
    if written.len() != joins {
        written.clear();
    }
    let mut written = written.into_iter();
    words()
        .zip(&segment.arguments)
        .filter(|(word, original)| {
            if joins_streams(word) {
                written.next().unwrap_or(false)
            } else {
                !word.is_empty() || original.is_empty()
            }
        })
        .map(|(word, _)| word.to_owned())
        .collect::<Vec<_>>()
        .into()
}

fn unbroken(word: &str) -> &str {
    word.trim_start_matches('\n')
}

fn joins_streams(word: &str) -> bool {
    word.trim_start_matches(|value: char| value.is_ascii_digit())
        .strip_prefix(">&")
        .is_some_and(|stream| {
            !stream.is_empty() && stream.bytes().all(|byte| byte.is_ascii_digit())
        })
}

/// Each word that reads as a stream join, in order, and whether a quote or an
/// escape makes it text. Substitutions and `$'...'` strings are not followed, so
/// a source with one reports no word.
fn joins_written_as_text(source: &str) -> Vec<bool> {
    let mut found = Vec::new();
    if ["`", "$(", "$'"]
        .iter()
        .any(|marker| source.contains(marker))
    {
        return found;
    }
    let (mut word, mut literal, mut quote) = (String::new(), false, None);
    let mut characters = source.chars();
    while let Some(character) = characters.next() {
        match (quote, character) {
            (Some(open), close) if open == close => quote = None,
            (None, '\'' | '"') => (literal, quote) = (true, Some(character)),
            (None | Some('"'), '\\') => match characters.next() {
                // A line continuation is no part of any word.
                Some('\n') | None => {}
                Some(escaped) => {
                    literal = true;
                    word.push(escaped);
                }
            },
            (None, space) if space.is_whitespace() => {
                if joins_streams(&word) {
                    found.push(literal);
                }
                word.clear();
                literal = false;
            }
            (_, other) => word.push(other),
        }
    }
    if joins_streams(&word) {
        found.push(literal);
    }
    found
}

pub(crate) fn leading_flags_and_operands<'a>(
    arguments: &'a [String],
    options_with_values: &BTreeSet<String>,
) -> Result<(BTreeSet<String>, &'a [String]), &'static str> {
    let mut flags = BTreeSet::new();
    let mut index = 0;
    while index < arguments.len() {
        let argument = &arguments[index];
        if argument == "--" {
            index += 1;
            break;
        }
        if !argument.starts_with('-') || argument == "-" {
            break;
        }
        let option_name = normalize_option_token(argument.split('=').next().unwrap_or(""))?;
        flags.insert(option_name.clone());
        let is_short = !argument.starts_with("--");
        let short_option = if is_short {
            argument.chars().take(2).collect()
        } else {
            option_name.clone()
        };
        let mut clustered_value_option = false;
        let mut clustered_value_attached = false;
        // The initial '-' is ASCII, so its byte boundary is known. Remaining
        // offsets are character boundaries, matching Python's string slicing.
        let has_cluster = is_short && argument.chars().nth(2).is_some();
        if has_cluster {
            for (offset, character) in argument.char_indices().skip(1) {
                if !python_is_alphanumeric(character) {
                    break;
                }
                let flag = format!("-{character}");
                flags.insert(flag.clone());
                if options_with_values.contains(&flag) {
                    clustered_value_option = true;
                    clustered_value_attached = offset + character.len_utf8() < argument.len();
                    break;
                }
            }
        }
        let takes_value = options_with_values.contains(&option_name)
            || options_with_values.contains(&short_option)
            || clustered_value_option;
        let has_attached_value = argument.contains('=')
            || (has_cluster && options_with_values.contains(&short_option))
            || clustered_value_attached;
        if takes_value && !has_attached_value {
            index += 1;
        }
        index += 1;
    }
    Ok((flags, &arguments[index.min(arguments.len())..]))
}

pub(super) fn option_values<'a>(
    arguments: &'a [String],
    option_names: &BTreeSet<String>,
    ordered_options: &[String],
    cluster_options_with_values: &BTreeSet<String>,
    skip_other_values: bool,
) -> Vec<&'a str> {
    let mut values = Vec::new();
    let mut index = 0;
    while index < arguments.len() {
        let argument = &arguments[index];
        let matched_option = ordered_options
            .iter()
            .find(|option| argument.starts_with(option.as_str()));
        let clustered_match = clustered_short_value(argument, cluster_options_with_values);
        let Some(matched_option) = matched_option else {
            if let Some((option, value)) = &clustered_match {
                if option_names.contains(option) {
                    if !value.is_empty() {
                        values.push(*value);
                    } else if let Some(value) = arguments.get(index + 1) {
                        values.push(value);
                        index += 2;
                        continue;
                    }
                }
            }
            let takes_next = cluster_options_with_values.contains(argument)
                || clustered_match.is_some_and(|(_, value)| value.is_empty());
            index += if skip_other_values && takes_next {
                2
            } else {
                1
            };
            continue;
        };
        if argument == matched_option {
            if let Some(value) = arguments.get(index + 1) {
                values.push(value);
                index += 2;
                continue;
            }
        } else {
            let suffix = &argument[matched_option.len()..];
            if let Some(value) = suffix.strip_prefix('=') {
                values.push(value);
            } else if matched_option.starts_with('-') && !matched_option.starts_with("--") {
                values.push(suffix);
            }
        }
        index += 1;
    }
    values
}

pub(crate) fn operands_without_options<'a>(
    arguments: &'a [String],
    options_with_values: &BTreeSet<String>,
) -> Result<Vec<&'a str>, &'static str> {
    let mut operands = Vec::new();
    let mut index = 0;
    let mut parse_options = true;
    while index < arguments.len() {
        let argument = &arguments[index];
        if parse_options && argument == "--" {
            parse_options = false;
            index += 1;
            continue;
        }
        if parse_options && argument.starts_with('-') && argument != "-" {
            let option_name = normalize_option_token(argument.split('=').next().unwrap_or(""))?;
            let clustered_match = clustered_short_value(argument, options_with_values);
            let mut takes_separate_value =
                options_with_values.contains(&option_name) && !argument.contains('=');
            if let Some((_, attached_value)) = clustered_match {
                takes_separate_value = attached_value.is_empty();
            }
            index += if takes_separate_value { 2 } else { 1 };
            continue;
        }
        operands.push(argument.as_str());
        index += 1;
    }
    Ok(operands)
}

fn clustered_short_value<'a>(
    argument: &'a str,
    option_names: &BTreeSet<String>,
) -> Option<(String, &'a str)> {
    if !argument.starts_with('-') || argument.starts_with("--") || argument.chars().nth(2).is_none()
    {
        return None;
    }
    for (offset, character) in argument.char_indices().skip(1) {
        if !python_is_alphanumeric(character) {
            return None;
        }
        let option = format!("-{character}");
        if option_names.contains(&option) {
            return Some((option, &argument[offset + character.len_utf8()..]));
        }
    }
    None
}

pub(super) fn split_option_setting(value: &str) -> Result<(String, String), &'static str> {
    // OpenSSH reads the keyword up to the first whitespace or `=`, then
    // accepts one optional `=` surrounded by whitespace before the argument,
    // so `SetEnv NAME=value` and `ControlPersist = 10m` keep their keyword.
    let normalized = python_trim(value);
    let key_end = normalized
        .char_indices()
        .find(|(_, character)| *character == '=' || python_is_whitespace(*character))
        .map_or(normalized.len(), |(index, _)| index);
    let key = &normalized[..key_end];
    let mut setting = python_trim(&normalized[key_end..]);
    if let Some(rest) = setting.strip_prefix('=') {
        setting = python_trim(rest);
    }
    // OpenSSH strips one pair of quotes around an argument, so
    // `ControlPersist = "no"` means the same as `ControlPersist no`.
    for quote in ['"', '\''] {
        if setting.len() >= 2 && setting.starts_with(quote) && setting.ends_with(quote) {
            setting = &setting[1..setting.len() - 1];
            break;
        }
    }
    Ok((lowercase(key)?, lowercase(setting)?))
}

/// The option region of an OpenSSH-style command line and the flags in it.
///
/// The region is everything before the second operand: the client parses
/// options before the destination and again right after it, then stops at
/// the first word of the remote command, so a word inside that command never
/// changes what the client does. Flags are collected in the same pass that
/// finds the region, so a value consumed by a short-option cluster such as
/// the login name in `-vl -G` is never read as a flag.
pub(super) fn option_region(
    arguments: &[String],
    options_with_values: &BTreeSet<String>,
) -> (BTreeSet<String>, usize) {
    let mut flags = BTreeSet::new();
    let mut operands = 0;
    let mut index = 0;
    while index < arguments.len() {
        let argument = &arguments[index];
        if argument == "--" {
            return (flags, index);
        }
        if !argument.starts_with('-') || argument == "-" {
            operands += 1;
            if operands == 2 {
                return (flags, index);
            }
            index += 1;
            continue;
        }
        flags.insert(argument.clone());
        let option_name = argument.split('=').next().unwrap_or("");
        if argument.contains('=') {
            flags.insert(option_name.to_owned());
        }
        let mut takes_next = options_with_values.contains(option_name) && !argument.contains('=');
        if !argument.starts_with("--") && argument.chars().nth(2).is_some() {
            // A short-option cluster ends at its first value-taking option.
            // That option reads the rest of the word, or the next word when
            // it is the final character.
            for (offset, character) in argument.char_indices().skip(1) {
                if !python_is_alphanumeric(character) {
                    continue;
                }
                let flag = format!("-{character}");
                let takes_value = options_with_values.contains(&flag);
                flags.insert(flag);
                if takes_value {
                    takes_next = offset + character.len_utf8() == argument.len();
                    break;
                }
            }
        }
        index += if takes_next { 2 } else { 1 };
    }
    (flags, arguments.len())
}

pub(crate) fn present_flags(
    arguments: &[String],
    options_with_values: &BTreeSet<String>,
) -> BTreeSet<String> {
    let mut flags = BTreeSet::new();
    let mut index = 0;
    while index < arguments.len() {
        let argument = &arguments[index];
        if argument == "--" {
            break;
        }
        flags.insert(argument.clone());
        let option_name = argument.split('=').next().unwrap_or("");
        if argument.starts_with('-') && argument.contains('=') {
            flags.insert(option_name.to_owned());
        }
        if argument.starts_with('-')
            && !argument.starts_with("--")
            && argument.chars().nth(2).is_some()
        {
            for character in argument.chars().skip(1) {
                if !python_is_alphanumeric(character) {
                    continue;
                }
                let flag = format!("-{character}");
                flags.insert(flag.clone());
                if options_with_values.contains(&flag) {
                    break;
                }
            }
        }
        index += if options_with_values.contains(option_name) && !argument.contains('=') {
            2
        } else {
            1
        };
    }
    flags
}
