//! A compound command goes to review as a whole when any one step cannot be
//! proven benign. The generic reason left agents guessing which step was the
//! problem, so they retried the whole command or gave up. When the other
//! steps are proven, name the unproven ones with a short label built only
//! from shape-checked tokens, never from raw command text.

use super::segment_proof::{
    exact_safe_segment_with_context, stdin_filter_segment, verified_cwd_compound_context,
};
use crate::CanonicalCommandV1;

const MAX_NAMED_STEPS: usize = 3;

/// A path lookup can answer presence without exposing shell definitions
/// or starting an untrusted program. Never echo an operand into the hint.
fn discovery_reason(model: &CanonicalCommandV1) -> Option<String> {
    if model.dialect != "posix" || model.transport != "shell_string" {
        return None;
    }
    let text = model.normalized_text.as_str();
    let (lookup, invocation) = match model.segments.len() {
        1 => (text, None),
        2 => {
            let (first, second) = text.split_once("&&").or_else(|| text.split_once(';'))?;
            (first, Some(second))
        }
        _ => return None,
    };
    let mut words = lookup.split_ascii_whitespace();
    match words.next()? {
        "which" | "type" | "whence" => {}
        "command" if matches!(words.next(), Some("-v" | "-V")) => {}
        _ => return None,
    }
    let name = words.next()?;
    if words.next().is_some() || !safe_token(name, 48, |c| matches!(c, '.' | '_' | '+')) {
        return None;
    }
    if let Some(command) = invocation {
        let mut args = command.split_ascii_whitespace();
        if args.next()? != name
            || !matches!(args.next()?, "--version" | "--help" | "-V" | "-h")
            || args.next().is_some()
        {
            return None;
        }
    }
    Some("Check availability now with `type -p NAME` alone, replacing NAME with the tool name. This checks the path without printing shell definitions or running the program. Use package metadata if you need its version. The original command still requires review.".to_owned())
}

/// A review reason naming the unproven steps of an otherwise proven compound
/// command, or `None` when the generic reason applies.
pub(super) fn unproven_steps_reason(
    model: &CanonicalCommandV1,
    context: super::PathContext<'_>,
) -> Option<String> {
    let total = model.segments.len();
    if model.confidence != "exact" || model.path_overridden || !model.wrapper_chain.is_empty() {
        return None;
    }
    if let Some(reason) = discovery_reason(model) {
        return Some(reason);
    }
    if total < 2 {
        return None;
    }
    let cwd = verified_cwd_compound_context(model, context);
    if cwd.is_none()
        && model
            .segments
            .iter()
            .any(|segment| segment.executable.as_deref() == Some("cd"))
    {
        return None;
    }
    let proof_context = super::PathContext {
        cwd: cwd.as_deref().or(context.cwd),
        ..context
    };
    let unproven: Vec<usize> = model
        .segments
        .iter()
        .enumerate()
        .filter(|(index, segment)| {
            !((*index == 0 && cwd.is_some())
                || stdin_filter_proven(segment, proof_context)
                || exact_safe_segment_with_context(model, segment, false, proof_context))
        })
        .map(|(index, _)| index)
        .collect();
    if unproven.is_empty() || unproven.len() == total {
        return None;
    }
    // Whether any proven step would still do something on its own. A step
    // that only filters what the step before it printed, and a leading `cd`,
    // are proven but carry no work of their own: telling the agent to run
    // them separately turns one review into two and leaves the same steps
    // under review, so the advice is withheld rather than reversed.
    let splittable = model.segments.iter().enumerate().any(|(index, segment)| {
        let proven = !unproven.contains(&index);
        let leading_cd = index == 0 && cwd.is_some();
        proven && !(stdin_filter_proven(segment, proof_context) || leading_cd)
    });
    let steps = unproven
        .iter()
        .take(MAX_NAMED_STEPS)
        .map(|index| (index + 1).to_string())
        .collect::<Vec<_>>();
    let labels = unproven
        .iter()
        .take(MAX_NAMED_STEPS)
        .map(|index| step_label(&model.segments[*index]))
        .collect::<Vec<_>>();
    let more = if unproven.len() > MAX_NAMED_STEPS {
        " and others"
    } else {
        ""
    };
    let (noun, verb, need) = if unproven.len() == 1 {
        ("Step", "is", "needs")
    } else {
        ("Steps", "are", "need")
    };
    let advice = if splittable {
        format!(
            " Run the proven-safe steps as separate commands; only the unproven {} {need} review.",
            noun.to_lowercase(),
        )
    } else {
        " The other steps do no work of their own, so splitting the command would not avoid the review.".to_owned()
    };
    Some(format!(
        "HOL Guard requires review because this command chains {total} steps and {noun} {}{more} ({}) {verb} not proven read-only.{advice}",
        steps.join(", "),
        labels.join(", "),
    ))
}

/// A pipeline stage that only filters standard input, including the session
/// variables a decompressor reads. Argument screening alone would call a
/// steered `xz -dc` proven and leave it out of the review guidance.
fn stdin_filter_proven(segment: &crate::CommandSegmentV1, context: super::PathContext<'_>) -> bool {
    let basename = segment
        .executable
        .as_deref()
        .map(super::executable_basename)
        .unwrap_or("");
    stdin_filter_segment(segment)
        && (!super::decompress_reads::decompress_viewer(basename)
            || super::decompress_reads::environment_clear(segment, context))
}

/// The executable basename plus a subcommand-shaped first argument, or a
/// neutral word when neither token has a safe shape.
pub(super) fn step_label(segment: &crate::CommandSegmentV1) -> String {
    let basename = segment
        .executable
        .as_deref()
        .map(|executable| executable.rsplit(['/', '\\']).next().unwrap_or(executable))
        .filter(|name| safe_token(name, 32, |character| matches!(character, '.' | '_' | '+')))
        .unwrap_or("command");
    // `git -C <dir> push` names its subcommand after the directory value.
    let mut skip_value = false;
    let first_operand = segment.arguments.iter().find(|argument| {
        if std::mem::take(&mut skip_value) {
            return false;
        }
        skip_value = matches!(argument.as_str(), "-C" | "-c");
        !argument.starts_with('-')
    });
    // Subcommands are short words; anything with digits or longer may be a
    // value (a ticket, a host, a name) that must not reach the reason text.
    let subcommand = first_operand.filter(|argument| {
        argument.len() <= 16
            && argument.starts_with(|character: char| character.is_ascii_lowercase())
            && argument
                .chars()
                .all(|character| character.is_ascii_lowercase() || character == '-')
    });
    match subcommand {
        Some(subcommand) => format!("{basename} {subcommand}"),
        None => basename.to_owned(),
    }
}

fn safe_token(value: &str, max_len: usize, extra: impl Fn(char) -> bool) -> bool {
    let mut characters = value.chars();
    value.len() <= max_len
        && characters
            .next()
            .is_some_and(|first| first.is_ascii_lowercase())
        && characters.all(|character| {
            character.is_ascii_lowercase()
                || character.is_ascii_digit()
                || character == '-'
                || extra(character)
        })
}

#[cfg(test)]
#[path = "compound_reason_tests.rs"]
mod tests;
