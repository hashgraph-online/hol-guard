//! Catalog names a Guard inspection looks up. `hol-guard command extensions
//! <id>`, `hol-guard command controls show <id>` and `hol-guard command
//! controls patterns <query> --tool <id>` read Guard's own command catalog:
//! the id or query selects an entry, and no file it spells is opened. An id
//! such as `command.kubernetes-secrets` names the extension that guards
//! Kubernetes Secrets, not a secret the command reads, so the keyword screen
//! sets those words aside once the diagnostics proof has admitted the whole
//! argument list. Every flag that points Guard at another home or workspace
//! is refused by that proof, so none of them reaches this mask.

use crate::CommandSegmentV1;

/// The program name alone, when a segment is a plain Guard catalog lookup the
/// diagnostics proof admits. Environment assignments, wrappers, a `PATH`
/// override and any word holding shell syntax keep the full text in view.
pub(super) fn segment_without_catalog_names(segment: &CommandSegmentV1) -> Option<String> {
    let executable = segment.executable.as_deref()?;
    let words: Vec<&str> = segment.arguments.iter().map(String::as_str).collect();
    let lookup = matches!(words.as_slice(), ["command", "extensions" | "controls", ..]);
    (matches!(
        super::executable_basename(executable),
        "hol-guard" | "hol-guard.exe"
    ) && lookup
        && segment.environment_names.is_empty()
        && segment.wrapper_chain.is_empty()
        && !segment.path_overridden
        && segment.tokens.len() == segment.arguments.len() + 1
        && !segment
            .tokens
            .iter()
            .any(|token| token.contains(super::filter_pattern_text::EXPANDABLE))
        && super::guard_diagnostics::safe_hol_guard_arguments(&segment.arguments))
    .then(|| segment.tokens[0].clone())
}

#[cfg(test)]
#[path = "guard_catalog_names_tests.rs"]
mod tests;
