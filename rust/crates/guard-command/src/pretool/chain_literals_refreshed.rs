//! A command substitution that runs on the other side of a pull or a
//! fast-forward merge.
//!
//! Each substitution is judged as a command of its own, on the files there
//! now. `git pull && echo "$(cat notes)"` opens `notes` after the pull, which
//! may have checked out a link to a file outside the checkout. The step that
//! holds the substitution is judged on a stand-in, which opens nothing, so the
//! proof of the pull never saw the file either. Here each such command is
//! judged once more as a step of the chain, where the proof of the pull
//! decides whether it may follow.

use super::inert::substitution_spans;
use guard_contracts::PreToolResultV1;

const REFRESH: &str = "native_exact_safe_git_origin_refresh";

/// The review a substitution of `command` earns beside the pull or merge that
/// `judged` allowed. `chain` is the text `judged` answers for, in which each
/// substitution is a stand-in. `None` when every one of them may run.
pub(super) fn held(
    command: &str,
    chain: &str,
    judged: &PreToolResultV1,
    evaluate: impl Fn(&str) -> PreToolResultV1,
) -> Option<PreToolResultV1> {
    if judged.minimum_action != "allow" || judged.reason_code != REFRESH {
        // A pull inside a substitution is allowed on its own, and the steps
        // after it are judged without it.
        return inside(command, chain, judged, evaluate);
    }
    let (spans, masked) = substitution_spans(command)?;
    let chars: Vec<char> = masked.chars().collect();
    spans
        .iter()
        .filter(|span| {
            let ahead: String = chars[..span.start.min(chars.len())].iter().collect();
            rewrites(&ahead) || rewrites(&span.body)
        })
        .map(|span| evaluate(&joined(chain, &span.body)))
        .find(|verdict| verdict.minimum_action != "allow")
}

fn inside(
    command: &str,
    chain: &str,
    judged: &PreToolResultV1,
    evaluate: impl Fn(&str) -> PreToolResultV1,
) -> Option<PreToolResultV1> {
    if judged.minimum_action != "allow" || !rewrites(command) {
        return None;
    }
    let (spans, _) = substitution_spans(command)?;
    spans
        .iter()
        .filter(|span| rewrites(&span.body))
        .map(|span| evaluate(&joined(&span.body, chain)))
        .find(|verdict| verdict.minimum_action != "allow")
}

/// Whether `text` names an operation that can change the checkout.
fn rewrites(text: &str) -> bool {
    text.contains("git")
        && text
            .split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_')))
            .any(|word| matches!(word, "pull" | "merge"))
}

/// `first`, then `next`. A comment or a heredoc ends with its line.
fn joined(first: &str, next: &str) -> String {
    let joint = if first.contains('#') || first.contains("<<") {
        "\n"
    } else {
        " && "
    };
    format!("{}{joint}{}", first.trim_end(), next.trim())
}
