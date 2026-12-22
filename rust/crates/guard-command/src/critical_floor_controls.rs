//! Guard control-command checks shared with native pre-tool enforcement.
use super::rules::{executable_name, guard_control_floor};
use crate::canonical_command::CanonicalCommand;
use crate::command_launcher_floors::{launcher_child_commands, shlex_split, MAX_LAUNCHER_CHILDREN};
use crate::critical_floor_context::parse_floor_command;
use crate::effect_decision::GuardAction;
use crate::CommandSegmentV1;

/// Words after a shell that are searched for its `-c`.
const MAX_SHELL_OPTIONS: usize = 8;

/// Reason code for a Guard control command the critical floors classify as a
/// block, so the native pre-tool path can refuse it exactly like the composite
/// evaluation instead of leaving it as a reviewable action.
pub(crate) fn guard_control_block_reason(segment: &CommandSegmentV1) -> Option<&'static str> {
    let executable = executable_name(segment);
    if executable != "hol-guard" && executable != "plugin-guard" {
        return None;
    }
    let normalized: Vec<String> = segment
        .arguments
        .iter()
        .map(|item| item.to_lowercase())
        .collect();
    match guard_control_floor(&normalized) {
        Some((GuardAction::Block, reason)) => Some(reason),
        _ => None,
    }
}

/// Whether any segment of `command`, including commands that `xargs`,
/// `parallel` or `find -exec` launch, is a Guard control command the critical
/// floors block. Uses the same depth and child limits as the composite walk.
pub(crate) fn guard_control_block_in_command(command: &CanonicalCommand) -> bool {
    fn walk(command: &CanonicalCommand, depth: usize, remaining: &mut usize) -> bool {
        for segment in &command.segments {
            if guard_control_block_reason(segment).is_some() {
                return true;
            }
            if depth >= 3 {
                continue;
            }
            let Ok(children) =
                launcher_child_commands(&executable_name(segment), &segment.arguments)
            else {
                return true;
            };
            for child in children {
                if *remaining == 0 {
                    return false;
                }
                *remaining -= 1;
                if walk(&child, depth + 1, remaining) {
                    return true;
                }
            }
        }
        false
    }
    let mut remaining = MAX_LAUNCHER_CHILDREN;
    walk(command, 0, &mut remaining)
}

/// Launcher form of [`guard_control_block_in_command`] for commands the native
/// parser leaves unmodeled (`xargs`, `parallel`, `find -exec`, and a shell
/// handed its script): scans the raw tokens for each launcher and checks the
/// commands it would run.
pub(crate) fn guard_control_block_in_launcher_text(text: &str) -> bool {
    launcher_text_blocks(text, 0)
}

/// The script a shell launch spells: the first operand after an option word
/// that holds `c`, as in `bash -c`, `sh -ec` and `bash -o pipefail -lc`.
fn spelled_script(options: &[String]) -> Option<&str> {
    let at = options
        .iter()
        .take(MAX_SHELL_OPTIONS)
        .position(|word| word.starts_with('-') && !word.starts_with("--") && word.contains('c'))?;
    options[at + 1..]
        .iter()
        .find(|word| !word.starts_with(['-', '+']))
        .map(String::as_str)
}

/// `text` without the statements that only print their words, so a printed
/// example such as `echo bash -c '...'` is not read as the launch it shows.
///
/// Printed text can still run when it is piped, written to a file, or
/// substituted into another command, and a function can take the name `echo`.
/// Text holding an unquoted pipe, redirect, parenthesis, brace, or any
/// expansion that runs a command is therefore read whole. So is text that
/// could make `echo` an alias, itself or through code it runs in this shell.
fn without_printed_statements(text: &str) -> Option<String> {
    let unquoted = text.replace(['\'', '"'], "").to_ascii_lowercase();
    if unquoted.contains("alias")
        || unquoted
            .split_whitespace()
            .any(|word| matches!(word.trim_end_matches(';'), "eval" | "source" | "."))
    {
        return None;
    }
    let mut statements = vec![String::new()];
    let mut quote = None;
    let mut characters = text.chars().peekable();
    while let Some(character) = characters.next() {
        let mut ends = false;
        match (quote, character) {
            (Some('\''), '\'') => quote = None,
            (Some('\''), _) => {}
            (_, '`' | '\\') => return None,
            (_, '$') if characters.peek() == Some(&'(') => return None,
            (Some('"'), '"') => quote = None,
            (Some(_), _) => {}
            (None, '\'' | '"') => quote = Some(character),
            (None, '|') if characters.peek() == Some(&'|') => {
                characters.next();
                ends = true;
            }
            (None, '|' | '<' | '>' | '(' | ')' | '{' | '}') => return None,
            (None, ';' | '&' | '\n') => ends = true,
            (None, _) => {}
        }
        if ends {
            statements.push(String::new());
        } else {
            statements.last_mut()?.push(character);
        }
    }
    if quote.is_some() {
        return None;
    }
    statements.retain(|statement| {
        !matches!(statement.split_whitespace().next(), Some("echo" | "printf"))
    });
    Some(statements.join("\n"))
}

fn launcher_text_blocks(text: &str, depth: usize) -> bool {
    let unprinted = without_printed_statements(text);
    let text = unprinted.as_deref().unwrap_or(text);
    let Ok(tokens) = shlex_split(text) else {
        return false;
    };
    let mut remaining = MAX_LAUNCHER_CHILDREN;
    for (index, token) in tokens.iter().enumerate() {
        let name = token
            .replace('\\', "/")
            .rsplit('/')
            .next()
            .unwrap_or("")
            .to_lowercase();
        if depth < 3 && matches!(name.as_str(), "sh" | "bash" | "dash" | "zsh" | "ksh") {
            let blocks = spelled_script(&tokens[index + 1..]).is_some_and(|script| {
                guard_control_block_in_command(&parse_floor_command(script, None, None))
                    || launcher_text_blocks(script, depth + 1)
            });
            if blocks {
                return true;
            }
        }
        if !matches!(name.as_str(), "xargs" | "parallel" | "find") {
            continue;
        }
        let Ok(children) = launcher_child_commands(&name, &tokens[index + 1..]) else {
            return true;
        };
        for child in children {
            if remaining == 0 {
                return false;
            }
            remaining -= 1;
            if guard_control_block_in_command(&child) {
                return true;
            }
        }
    }
    false
}

#[cfg(test)]
#[path = "critical_floor_controls_tests.rs"]
mod tests;
