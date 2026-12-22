//! A command with its file redirects, grouping and backgrounding taken off.
//!
//! A redirect only adds an effect to the command it sits on. It never removes
//! one, so a command that is blocked without its redirects stays blocked with
//! them. Readers that split a command into words can take a redirect operator
//! or its target for an argument, so the redirect-free text is judged as well
//! and its block wins.
//!
//! [`strip`] only feeds that second judgement, which can raise a decision and
//! never lower one.
//!
//! Input redirects stay: they choose what a program reads, so the command
//! without them is a different one.

use super::chain_literals::launch::leave_a_review;
use super::{extract_generic_signals, payload_with_command};
use guard_contracts::{PreToolActionTypeV1, PreToolResultV1};
use serde_json::Value;

/// The decision for `payload`, raised to the block of a reading of its command
/// when that one is blocked and `judged` is not. A check that cannot finish
/// (`expired`, or too many background jobs to read) leaves at least a review
/// and never a block the user cannot approve.
pub(super) fn keep_blocks(
    mut judged: PreToolResultV1,
    payload: &Value,
    expired: impl Fn() -> bool,
    evaluate: impl Fn(&Value) -> PreToolResultV1,
) -> PreToolResultV1 {
    let named = judged.minimum_action == "block" && judged.reason_code != UNREAD;
    if named || judged.action.action_type != PreToolActionTypeV1::Command {
        return judged;
    }
    let Some(command) = extract_generic_signals(payload)
        .ok()
        .and_then(|signals| signals.command)
    else {
        return judged;
    };
    let (readings, unread_jobs) = bare_readings(&command);
    let ask = |text: &str| evaluate(&payload_with_command(payload, &command, text));
    for bare in readings {
        // Copies and `/dev/null` sinks are on most commands. An allowed one is
        // not judged twice for them.
        if !bare.wrapped && bare.targets.is_empty() && judged.minimum_action == "allow" {
            continue;
        }
        if expired() {
            leave_a_review(&mut judged, TIMED_OUT);
            return judged;
        }
        let mut blocked = ask(&bare.text);
        let unread = blocked.reason_code == UNREAD;
        let timed_out = blocked.reason_code == TIMED_OUT;
        // Of what a spent deadline returns, only a named finding is an answer.
        let named = blocked.minimum_action == "block" && !unread && !timed_out;
        if !named
            && !matches!(blocked.minimum_action.as_str(), "allow" | "warn")
            && (timed_out || expired())
        {
            leave_a_review(&mut judged, TIMED_OUT);
            return judged;
        }
        // A command that uses the file it writes, or that silenced output, is
        // not the command without the redirect: only a named finding carries
        // over to it. A job the foreground refuses carries its block too.
        if blocked.minimum_action != "block"
            || (unread
                && (judged.minimum_action == "block"
                    || (bare.split && !(bare.job && wrapper_free::refused_alone(&bare.text, ask)))
                    || bare.silenced
                    || bare.uses_target()))
        {
            continue;
        }
        blocked.action.sensitive_target |= judged.action.sensitive_target;
        return blocked;
    }
    if unread_jobs {
        leave_a_review(&mut judged, "native_command_extension_uncertain");
    }
    judged
}

/// The block for a command Guard could not read, as opposed to a named finding.
const UNREAD: &str = "native_command_extension_evaluation_failed";
const TIMED_OUT: &str = "native_command_extension_evaluation_timed_out";

/// The most background jobs read one by one. Each costs a whole evaluation.
const MAX_JOBS: usize = 16;

/// The readings of `command` to judge beside it: every output redirect out
/// first, then only the ordinary ones, because a command can be blocked for
/// where one of its own redirects writes. Each then loses its groups, and the
/// last readings are each of its background jobs on its own. The flag says
/// there were more jobs than [`MAX_JOBS`], so none was read on its own.
fn bare_readings(command: &str) -> (Vec<Stripped>, bool) {
    let mut unread_jobs = false;
    let mut readings: Vec<Stripped> = Vec::new();
    for (all, split) in [(true, false), (false, false), (true, true), (false, true)] {
        let mut bare = strip(command, all).unwrap_or_else(|| Stripped {
            text: command.trim().to_owned(),
            targets: Vec::new(),
            silenced: false,
            wrapped: false,
            split: false,
            job: false,
        });
        if let Some(text) = ungroup(&bare.text) {
            bare.text = text;
            bare.wrapped = true;
        }
        let jobs = wrapper_free::jobs(&bare.text);
        // Backgrounding left in a reading means an unreadable verdict is not
        // the plain command's, so only a named finding carries over.
        bare.split |= !jobs.is_empty();
        let texts = if split && jobs.len() > MAX_JOBS {
            unread_jobs = true;
            Vec::new()
        } else if split {
            jobs.into_iter()
                .map(|job| ungroup(&job).unwrap_or(job))
                .collect()
        } else {
            vec![std::mem::take(&mut bare.text)]
        };
        for text in texts {
            let wrapped = bare.wrapped || split;
            if text != command.trim() && readings.iter().all(|seen| seen.text != text) {
                readings.push(Stripped {
                    text,
                    targets: bare.targets.clone(),
                    wrapped,
                    job: split,
                    ..bare
                });
            }
        }
    }
    (readings, unread_jobs)
}

/// A command with redirects taken out, and the files they would have written.
pub(super) struct Stripped {
    pub(super) text: String,
    targets: Vec<String>,
    silenced: bool,
    wrapped: bool,
    /// The text holds, or is one of, several background jobs, so only a named
    /// finding carries over.
    split: bool,
    /// The text is one background job on its own.
    job: bool,
}

impl Stripped {
    fn uses_target(&self) -> bool {
        self.targets.iter().any(|target| {
            let name = unquoted(target);
            // A whole word, so that `err.log` is not found inside `dir/err.log`.
            !name.is_empty()
                && self
                    .text
                    .split(|c: char| c.is_whitespace() || ";&|()<>\"'=".contains(c))
                    .any(|word| word.strip_prefix("./").unwrap_or(word) == name)
        })
    }
}

fn unquoted(target: &str) -> &str {
    target.trim_matches(['"', '\''])
}

/// A log-like file: a name in the working directory or directly in `/tmp`.
fn is_ordinary(target: &str) -> bool {
    let name = unquoted(target);
    let name = name.strip_prefix("/tmp/").unwrap_or(name);
    !name.is_empty() && !name.contains(['/', '$', '`', '(', '~'])
}

/// `command` without its output redirects, descriptor copies and `/dev/null`
/// reads, or `None` when it has none. With `all` false, only redirects to an
/// ordinary file or to nowhere come out. Other input redirects, heredocs,
/// here-strings and process substitutions supply text or run commands, so
/// they stay.
pub(super) fn strip(command: &str, all: bool) -> Option<Stripped> {
    let chars: Vec<char> = command.chars().collect();
    let compares = crate::shell_conditional::comparison_positions(command);
    let mut out = String::with_capacity(command.len());
    let mut heredocs: Vec<String> = Vec::new();
    let mut targets: Vec<String> = Vec::new();
    let mut removed = false;
    let mut silenced = false;
    let mut arithmetic = 0usize;
    let mut double = false;
    // Parentheses open inside a `$(...)` that itself sits in double quotes.
    let mut quoted_substitutions: Vec<usize> = Vec::new();
    let mut index = 0;
    while index < chars.len() {
        let current = chars[index];
        let next = chars.get(index + 1).copied();
        if current == '\\' {
            out.extend(&chars[index..(index + 2).min(chars.len())]);
            index += 2;
            continue;
        }
        if double {
            if current == '"' {
                double = false;
            } else if current == '$' && next == Some('(') {
                quoted_substitutions.push(1);
                double = false;
                out.push_str("$(");
                index += 2;
                continue;
            }
            out.push(current);
            index += 1;
            continue;
        }
        match current {
            '"' => double = true,
            '\'' => {
                let end = quoted_end(&chars, index);
                out.extend(&chars[index..end]);
                index = end;
                continue;
            }
            '#' if starts_word(&out) => {
                while index < chars.len() && chars[index] != '\n' {
                    out.push(chars[index]);
                    index += 1;
                }
                continue;
            }
            '(' => {
                if next == Some('(') {
                    arithmetic += 1;
                    out.push_str("((");
                    index += 2;
                    continue;
                }
                if let Some(depth) = quoted_substitutions.last_mut() {
                    *depth += 1;
                }
            }
            ')' => {
                if arithmetic > 0 && next == Some(')') {
                    arithmetic -= 1;
                    out.push_str("))");
                    index += 2;
                    continue;
                }
                if let Some(depth) = quoted_substitutions.last_mut() {
                    *depth -= 1;
                    if *depth == 0 {
                        quoted_substitutions.pop();
                        double = true;
                    }
                }
            }
            '\n' if !heredocs.is_empty() => {
                out.push('\n');
                index = copy_bodies(&chars, index + 1, &mut heredocs, &mut out);
                continue;
            }
            '<' if next == Some('<') => {
                if chars.get(index + 2) == Some(&'<') {
                    out.push_str("<<<");
                    index += 3;
                } else {
                    if arithmetic == 0 {
                        if let Some(delimiter) = delimiter(&chars, index + 2) {
                            heredocs.push(delimiter);
                        }
                    }
                    out.push_str("<<");
                    index += 2;
                }
                continue;
            }
            // `<>` and `<&` are input redirects; keep them whole.
            '<' if matches!(next, Some('>' | '&')) => {
                out.push(current);
                out.extend(next);
                index += 2;
                continue;
            }
            '<' if arithmetic == 0 && !compares.contains(&index) => {
                let mut start = index + 1;
                while matches!(chars.get(start), Some(' ' | '\t')) {
                    start += 1;
                }
                let stop = word_end(&chars, start);
                if chars[start..stop].iter().collect::<String>() == "/dev/null" {
                    drop_descriptor(&mut out);
                    out.push(' ');
                    removed = true;
                    index = stop;
                    continue;
                }
            }
            '>' | '&' if arithmetic == 0 && !compares.contains(&index) => {
                let operator = current != '&' || next == Some('>');
                let process = current == '>' && next == Some('(');
                if operator && !process {
                    let mut end = index + 1;
                    while end < chars.len() && matches!(chars[end], '>' | '&' | '|') {
                        // `>&`, `>>` and `>|` are one operator; a `&` or `|`
                        // after a finished one separates commands.
                        let pair = (chars[end - 1], chars[end]);
                        if !matches!(pair, ('>', '>' | '&' | '|') | ('&', '>')) {
                            break;
                        }
                        end += 1;
                    }
                    let copies = chars[end - 1] == '&';
                    while matches!(chars.get(end), Some(' ' | '\t')) {
                        end += 1;
                    }
                    // `> >(tee log)` runs a command of its own.
                    let substituted = matches!(chars.get(end), Some('<' | '>'))
                        && chars.get(end + 1) == Some(&'(');
                    let stop = if substituted {
                        end
                    } else {
                        word_end(&chars, end)
                    };
                    let target: String = chars[end..stop].iter().collect();
                    let descriptor =
                        copies && (target == "-" || target.bytes().all(|b| b.is_ascii_digit()));
                    let nowhere = !substituted && (descriptor || target == "/dev/null");
                    if !(all || nowhere || is_ordinary(&target) && !substituted) {
                        out.extend(&chars[index..stop.max(end)]);
                        index = stop.max(end);
                        continue;
                    }
                    drop_descriptor(&mut out);
                    out.push(' ');
                    // A redirect that was a whole command leaves the no-op,
                    // so the list around it still reads as one.
                    if is_whole_command(&out, &chars[stop..]) {
                        out.push(':');
                    }
                    removed = true;
                    silenced |= target == "/dev/null";
                    if !nowhere {
                        targets.push(target);
                    }
                    index = stop;
                    continue;
                }
                if process {
                    out.push(current);
                    index += 1;
                    continue;
                }
            }
            _ => {}
        }
        out.push(current);
        index += 1;
    }
    let text = out.trim();
    (removed && !text.is_empty()).then(|| Stripped {
        text: text.to_owned(),
        targets,
        silenced,
        wrapped: false,
        split: false,
        job: false,
    })
}

fn starts_word(out: &str) -> bool {
    out.chars()
        .next_back()
        .is_none_or(|last| last.is_whitespace() || matches!(last, ';' | '&' | '|' | '('))
}

fn is_whole_command(before: &str, after: &[char]) -> bool {
    let ends_list = |c: char| matches!(c, ';' | '&' | '|' | '\n');
    let last = before.trim_end_matches([' ', '\t']).chars().next_back();
    let next = after.iter().copied().find(|c| !matches!(c, ' ' | '\t'));
    last.is_none_or(|c| ends_list(c) || matches!(c, '(' | '{'))
        && next.is_none_or(|c| ends_list(c) || matches!(c, ')' | '}'))
}

/// Takes the `2` of `2>file`, or the `{log}` of `{log}>file`, back out.
fn drop_descriptor(out: &mut String) {
    let start = out
        .rfind(|c: char| c.is_whitespace() || matches!(c, ';' | '&' | '|' | '(' | ')'))
        .map_or(0, |at| {
            at + out[at..].chars().next().map_or(1, char::len_utf8)
        });
    let word = &out[start..];
    let number = !word.is_empty() && word.bytes().all(|b| b.is_ascii_digit());
    let variable = word.len() > 2 && word.starts_with('{') && word.ends_with('}');
    if number || variable {
        out.truncate(start);
    }
}

/// The index after the single-quoted text opening at `start`.
fn quoted_end(chars: &[char], start: usize) -> usize {
    let escapes = start > 0 && chars[start - 1] == '$';
    let mut index = start + 1;
    while index < chars.len() {
        if escapes && chars[index] == '\\' {
            index += 2;
            continue;
        }
        if chars[index] == '\'' {
            return index + 1;
        }
        index += 1;
    }
    chars.len()
}

/// The index after the shell word starting at `start`.
fn word_end(chars: &[char], start: usize) -> usize {
    let mut index = start;
    let mut depth = 0usize;
    let mut double = false;
    let mut backtick = false;
    while index < chars.len() {
        match chars[index] {
            '\\' => index += 1,
            '\'' if !double => {
                index = quoted_end(chars, index);
                continue;
            }
            '"' => double = !double,
            '`' => backtick = !backtick,
            '(' if depth > 0 || (index > start && chars[index - 1] == '$') => depth += 1,
            ')' if depth > 0 => depth -= 1,
            c if depth == 0
                && !double
                && !backtick
                && (c.is_whitespace() || matches!(c, ';' | '&' | '|' | '(' | ')' | '<' | '>')) =>
            {
                break;
            }
            _ => {}
        }
        index += 1;
    }
    index.min(chars.len())
}

/// The heredoc delimiter named after `<<` at `start`, without its quoting.
fn delimiter(chars: &[char], start: usize) -> Option<String> {
    let mut index = start;
    if chars.get(index) == Some(&'-') {
        index += 1;
    }
    while matches!(chars.get(index), Some(' ' | '\t')) {
        index += 1;
    }
    let word: String = chars[index..word_end(chars, index)]
        .iter()
        .filter(|c| !matches!(c, '\'' | '"' | '\\'))
        .collect();
    (!word.is_empty()).then_some(word)
}

/// Copies the pending heredoc bodies as they are and returns the index after
/// the last closing line.
fn copy_bodies(
    chars: &[char],
    mut index: usize,
    heredocs: &mut Vec<String>,
    out: &mut String,
) -> usize {
    while index < chars.len() && !heredocs.is_empty() {
        let end = chars[index..]
            .iter()
            .position(|c| *c == '\n')
            .map_or(chars.len(), |at| index + at);
        let line: String = chars[index..end].iter().collect();
        if line.trim_start_matches('\t') == heredocs[0] {
            heredocs.remove(0);
        }
        out.push_str(&line);
        if end < chars.len() {
            out.push('\n');
        }
        index = end + 1;
    }
    index.min(chars.len())
}

#[path = "wrapper_free.rs"]
mod wrapper_free;
pub(in crate::pretool) use wrapper_free::ungroup;

#[cfg(test)]
#[path = "redirect_free_tests.rs"]
mod tests;
