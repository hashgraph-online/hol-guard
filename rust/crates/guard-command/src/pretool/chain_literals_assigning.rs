//! Which words of a step set a shell variable.
//!
//! `K=/usr/bin/kubectl; $K get events --field-selector reason=Killing` was
//! refused because `reason=Killing` has the shape of a setting. A `NAME=value`
//! sets a name only ahead of the command word, or as an operand of `export`;
//! every other builtin that could set one refuses the whole command.

use super::lex::{Stage, Token};
use super::{assignment, listed, word_text, Binding, ReplacementBudget, KEYWORDS};
use std::collections::{HashMap, HashSet};

/// The step's words after its leading keywords.
fn body<'a>(chars: &[char], stage: &'a [(usize, usize)]) -> &'a [(usize, usize)] {
    let skip = stage
        .iter()
        .take_while(|&&(start, end)| {
            listed(KEYWORDS, &chars[start..end].iter().collect::<String>())
        })
        .count();
    &stage[skip..]
}

/// Every name set ahead of a command word. Names `export` sets are added when
/// its step is read.
pub(super) fn leading_names(chars: &[char], list: &[(Vec<Stage>, Token)]) -> HashSet<String> {
    list.iter()
        .flat_map(|(stages, _)| stages)
        .flat_map(|stage| {
            body(chars, stage)
                .iter()
                .map_while(|&(start, end)| assignment(&chars[start..end]).map(|(name, _)| name))
        })
        .collect()
}

/// Whether a step could set a name. A command word that is not fully known
/// counts as one that could.
pub(super) fn may_assign(
    chars: &[char],
    stage: &[(usize, usize)],
    bindings: &HashMap<String, Binding>,
    budget: &ReplacementBudget,
) -> bool {
    let words = body(chars, stage);
    let sets = |&(start, end): &(usize, usize)| assignment(&chars[start..end]).is_some();
    let Some(first) = words.first() else {
        return false;
    };
    if sets(first) {
        return true;
    }
    // Reading the command word spends budget, so only when it matters.
    if !words.iter().any(sets) {
        return false;
    }
    let program = word_text(chars, *first, bindings, budget)
        .is_some_and(|name| name != "export" && !listed(KEYWORDS, &name));
    !program
}
