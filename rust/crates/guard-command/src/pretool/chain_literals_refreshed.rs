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

use super::inert::{entry_end, substitution_spans};
use guard_contracts::PreToolResultV1;

const REFRESH: &str = "native_exact_safe_git_origin_refresh";

/// The review a substitution of `command` earns beside a pull or merge.
/// `chain` is the text `judged` answers for, in which each substitution is a
/// stand-in. `None` when every one of them may run.
pub(super) fn held(
    command: &str,
    chain: &str,
    judged: &PreToolResultV1,
    evaluate: impl Fn(&str) -> PreToolResultV1,
) -> Option<PreToolResultV1> {
    if judged.minimum_action != "allow" || !rewrites(command) {
        return None;
    }
    let (spans, masked) = substitution_spans(command)?;
    let chars: Vec<char> = masked.chars().collect();
    let refused = |text: String| Some(evaluate(&text)).filter(|v| v.minimum_action != "allow");
    for (at, span) in spans.iter().enumerate() {
        if rewrites(&span.body) {
            // The steps of the chain, and the substitutions beside this one,
            // may run after the pull it holds.
            let pulled = entered(chain, &span.body);
            let beside = spans.iter().enumerate().filter(|(other, _)| *other != at);
            let found = beside
                .map(|(_, other)| joined(&pulled, &other.body))
                .chain([pulled.clone()])
                .find_map(refused);
            if found.is_some() {
                return found;
            }
        }
        // A pull the chain itself runs ahead of this substitution.
        if judged.reason_code == REFRESH {
            let ahead: String = chars[..span.start.min(chars.len())].iter().collect();
            if rewrites(&ahead) {
                if let Some(found) = refused(joined(chain, &span.body)) {
                    return Some(found);
                }
            }
        }
    }
    None
}

/// `chain` with `body` run first, behind the `cd` the chain opens with.
fn entered(chain: &str, body: &str) -> String {
    let chars: Vec<char> = chain.chars().collect();
    let (opening, rest) = chars.split_at(entry_end(&chars));
    let opening: String = opening.iter().collect();
    let rest: String = rest.iter().collect();
    format!("{opening} {}", joined(body, &rest))
}

/// Whether `text` may name an operation that can change the checkout. The
/// shell drops quotes and escapes inside a word, so `git p'ull'` is a pull,
/// and `$'...'` can spell any word.
fn rewrites(text: &str) -> bool {
    if text.contains("$'") {
        return true;
    }
    let plain = text.replace("\\\n", "").replace(['\'', '"', '\\'], "");
    plain.contains("git")
        && plain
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
