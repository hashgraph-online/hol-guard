//! Unquoted patterns in a Windows workspace chain: a step may name one only
//! where the shell would hand it to the reader unchanged.
use super::{leaves_root_unchanged, Action, Program, Run, Step, Token};
use crate::pretool::workspace_contained::links::glob::shell_words;
use std::path::Path;

/// Whether each pattern in a step reaches its program as written: a word
/// holding `*` or `?` sits only in a reader step that every earlier step
/// leaves the root unchanged for, and the shell, expanding it in `current`,
/// finds no name to match, so it hands the pattern over unchanged. A quoted
/// word that looks like a pattern is held to the same rule, and a bracket,
/// which the reader does not model as a pattern, keeps the review.
pub(super) fn patterns_match_nothing(
    tokens: &[Token],
    action: &Action,
    steps: &[Step],
    current: &Path,
) -> bool {
    let words = || {
        tokens
            .iter()
            .filter(|token| !token.1)
            .map(|token| token.0.as_str())
    };
    if words().any(|word| word.contains(['[', ']'])) {
        return false;
    }
    if !words().any(|word| word.contains(['*', '?'])) {
        return true;
    }
    let reader = |action: &Action| {
        matches!(
            action,
            Action::Run(Run {
                program: Program::Reader { .. },
                ..
            })
        )
    };
    reader(action)
        && steps
            .iter()
            .all(|step| reader(&step.action) || leaves_root_unchanged(&step.action))
        && words()
            .filter(|word| word.contains(['*', '?']))
            .all(|word| {
                !guard_secure_fs::credential_named_path(Path::new(word))
                    && shell_words(word, current).is_some_and(|names| names == [word])
            })
}
