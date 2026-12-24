//! A program a command looks up before it runs it, read under its own name.
//!
//! `N=$(command -v node); $N tools/a.mjs` starts the program `node tools/a.mjs`
//! starts. Guard read only the second: the first held a program no reader
//! could name, so it was refused with no approval to give. Written straight
//! into the command position, `$(which rm) -rf DIR` had the opposite fault: it
//! asked for a review where `rm -rf DIR` is stopped.
//!
//! The restatement allows nothing by itself. It is judged in full, and the
//! answer is never weaker than a review.

use guard_contracts::PreToolResultV1;
use serde_json::Value;
use std::time::Instant;

const EVALUATION_FAILED: &str = "native_command_extension_evaluation_failed";
/// The reviews a command keeps when the checks that would have settled it, or
/// sent it to the sandbox, ran out of time. Each is also an ordinary review.
const LEFT_BY_A_LATE_CHECK: [&str; 4] = [
    "native_command_extension_evaluation_timed_out",
    "native_command_extension_review",
    "native_command_redirect_write_review",
    "native_command_review_required",
];

const MAX_LOOKUPS: usize = 16;

/// How a lookup is written in the restatement.
#[derive(Clone, Copy)]
pub(super) enum Read {
    /// The program it looks up first.
    First,
    /// The program it falls back to, in `which python3 || which python`.
    Fallback,
    /// `env`, for a lookup that finds nothing.
    Absent,
    /// The lookup itself, without the quotes around it.
    Unquoted,
}

/// Replace a verdict that could not name a looked-up program with the verdict
/// for the command that names it.
pub(super) fn rejudge(
    raw: PreToolResultV1,
    payload: &Value,
    context: super::super::PathContext<'_>,
    deadline: Option<Instant>,
    judge: impl Fn(&Value) -> PreToolResultV1,
) -> PreToolResultV1 {
    let failed = raw.reason_code == EVALUATION_FAILED;
    if !failed && !matches!(raw.minimum_action.as_str(), "review" | "require-reapproval") {
        return raw;
    }
    let Some(command) = super::extract_generic_signals(payload)
        .ok()
        .and_then(|signals| signals.command)
    else {
        return raw;
    };
    let judged = |text: &str| judge(&super::payload_with_command(payload, &command, text));
    let read = |read: Read| with_lookups(&command, read).map(|text| judged(&text));
    let Some(named) = with_lookups(&command, Read::First) else {
        return raw;
    };
    // Read right after each judgement: whether that one may have lost a check.
    let spent = || crate::pretool::git_probe::probe_budget_spent(deadline);
    let first = judged(&named);
    let first_late = spent();
    // A lookup with no fallback names one program, and one program has one
    // answer. Judged again, the same text could run out of time and differ.
    let fallback = with_lookups(&command, Read::Fallback)
        .filter(|text| *text != named)
        .map(|text| judged(&text));
    let late = [first_late, spent()];
    if let Some(stopped) = [Some(&first), fallback.as_ref()]
        .into_iter()
        .flatten()
        .find(|judged| stopped(judged))
    {
        return stopped.clone();
    }
    // A lookup that finds nothing leaves the word after it in the command
    // position, so `N=$(which x); $N rm -rf DIR` runs `rm`. `env` runs the
    // word after it too, and its reading stands for that case.
    if let Some(absent) = read(Read::Absent).filter(stopped) {
        return if failed { raw } else { absent };
    }
    let readings: Vec<PreToolResultV1> = [Some(first), fallback].into_iter().flatten().collect();
    let question = readings
        .iter()
        .zip(late)
        .filter(|(judged, _)| asks(judged))
        .max_by_key(|(judged, _)| strictness(judged))
        .map(|(judged, late)| (judged.clone(), late));
    // The raw text had a review of its own. A saved answer to that review must
    // not cover a named command that asks for more.
    if !failed {
        return question
            .map(|(judged, _)| judged)
            .filter(|judged| strictness(judged) > strictness(&raw))
            .unwrap_or(raw);
    }
    let contained = |judged: &PreToolResultV1| judged.minimum_action == "sandbox-required";
    // Either program may be the one that runs. When one needs the sandbox and
    // the other needs an answer from the user, a sandboxed run would skip the
    // question and an approved run would skip the sandbox, so the refusal holds.
    if readings
        .iter()
        .any(|judged| judged.reason_code == EVALUATION_FAILED)
    {
        return raw;
    }
    if let Some((question, late)) = question.filter(|_| readings.iter().any(contained)) {
        return unfinished(question, late, &readings).unwrap_or(raw);
    }
    let Some(judged) = readings.into_iter().max_by_key(strictness) else {
        return raw;
    };
    match judged.minimum_action.as_str() {
        "review" | "require-reapproval" => judged,
        "allow" | "warn" => super::chain_literals::launch::reviewed(judged),
        // The launcher rebuilds its shape from the raw text. A command it
        // cannot contain gets the review the lookup gets without quotes. So
        // does one that keeps the program in a name, `N=$(which node); $N a.js`,
        // where no spelling of the lookup has a review of its own. Any other
        // stop on the unquoted text keeps the refusal.
        "sandbox-required"
            if super::chain_literals::launch::launches_as_judged(&judged, &command, context) =>
        {
            judged
        }
        _ => match read(Read::Unquoted) {
            Some(unquoted) if unquoted.minimum_action == "review" => unquoted,
            Some(unquoted) if unquoted.reason_code != EVALUATION_FAILED => raw,
            _ if judged.reason_code == crate::pretool::workspace_contained::REASON => {
                super::chain_literals::launch::reviewed(judged)
            }
            _ => raw,
        },
    }
}

/// The question that says a check did not finish, where time ran out between
/// the two programs. Both may need the sandbox then, and the one judged late
/// kept only the review it started from, so the refusal would rest on a check
/// that never ran. `late` is about the program that asks: a question reached
/// in time is final, however long the judgements after it took.
fn unfinished(
    mut question: PreToolResultV1,
    late: bool,
    readings: &[PreToolResultV1],
) -> Option<PreToolResultV1> {
    let boxed = crate::pretool::workspace_contained::REASON;
    let late = late
        && question.minimum_action == "review"
        && LEFT_BY_A_LATE_CHECK.contains(&question.reason_code.as_str())
        && readings.iter().all(|judged| {
            judged.minimum_action != "sandbox-required" || judged.reason_code == boxed
        });
    crate::native_command_controls::explain_timed_out_review(&mut question, late);
    late.then_some(question)
}

fn stopped(judged: &PreToolResultV1) -> bool {
    judged.minimum_action == "block" && judged.reason_code != EVALUATION_FAILED
}

fn asks(judged: &PreToolResultV1) -> bool {
    matches!(
        judged.minimum_action.as_str(),
        "review" | "require-reapproval"
    )
}

fn strictness(judged: &PreToolResultV1) -> (usize, bool) {
    strictness_of(&judged.minimum_action, &judged.reason_code)
}

/// How strict an answer is. Of two reviews, the one that names a reason of
/// its own, such as a sensitive target, says more than the general one.
fn strictness_of(action: &str, reason: &str) -> (usize, bool) {
    let known = ["allow", "warn", "sandbox-required", "review"];
    let rank = known.iter().position(|name| *name == action);
    (
        rank.unwrap_or(known.len()),
        reason != "native_command_review_required",
    )
}

/// `text` with each substitution that only looks up one program written the
/// way `read` asks for; `None` when that changes nothing.
pub(super) fn with_lookups(text: &str, read: Read) -> Option<String> {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    let mut found = 0;
    while let Some(at) = rest.find(['$', '`']) {
        let (before, here) = rest.split_at(at);
        let escaped = before.chars().rev().take_while(|c| *c == '\\').count() % 2 == 1;
        out.push_str(before);
        let lookup = [("$(", ')'), ("`", '`')]
            .into_iter()
            .find_map(|(open, close)| here.strip_prefix(open)?.split_once(close))
            .filter(|_| !escaped)
            .and_then(|(body, after)| Some((looked_up(body)?, after)));
        let Some(((first, fallback), after)) = lookup else {
            out.push_str(&here[..1]);
            rest = &here[1..];
            continue;
        };
        found += 1;
        if found > MAX_LOOKUPS {
            return None;
        }
        rest = after;
        match read {
            Read::First => out.push_str(first),
            Read::Fallback => out.push_str(fallback.unwrap_or(first)),
            Read::Absent => out.push_str("env"),
            Read::Unquoted => {
                let quoted = before.ends_with('"') && !before.ends_with("\\\"");
                if let Some(after) = after.strip_prefix('"').filter(|_| quoted) {
                    out.pop();
                    rest = after;
                }
                out.push_str(&here[..here.len() - after.len()]);
            }
        }
    }
    out.push_str(rest);
    (out != text).then_some(out)
}

/// The program `body` looks up and the one it falls back to, when that is all
/// it does. `|| true` only keeps `set -e` from ending the script.
fn looked_up(body: &str) -> Option<(&str, Option<&str>)> {
    match body.split_once("||") {
        Some((first, other)) if matches!(other.trim(), "true" | ":") => {
            Some((lookup(first)?, None))
        }
        Some((first, other)) => Some((lookup(first)?, Some(lookup(other)?))),
        None => Some((lookup(body)?, None)),
    }
}

fn lookup(text: &str) -> Option<&str> {
    let mut words: Vec<&str> = text.split([' ', '\t']).filter(|w| !w.is_empty()).collect();
    match words.as_slice() {
        [.., "2>/dev/null"] => words.truncate(words.len() - 1),
        [.., "2>", "/dev/null"] => words.truncate(words.len() - 2),
        _ => {}
    }
    let name = match words.as_slice() {
        ["which", name]
        | ["command", "-v", name]
        | ["whence", "-p", name]
        | ["type", "-p" | "-P", name] => *name,
        _ => return None,
    };
    let plain = name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+' | '/'));
    (plain && !name.starts_with('-')).then_some(name)
}

#[cfg(test)]
#[path = "looked_up_program_tests.rs"]
mod tests;
