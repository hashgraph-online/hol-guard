//! When a path that spells `*`, `?`, `{` or `}` names one file, not a pattern.

use std::path::Path;

use super::{
    lowered_parts, resolve_candidate, scannable::credential_named_file, sensitive_path_family,
    EXTERNAL_SENSITIVE_PARTS, SENSITIVE_SEARCH_BASENAMES,
};

const PATTERN_CHARACTERS: [char; 4] = ['*', '?', '{', '}'];

pub(super) fn has_pattern_characters(path: &str) -> bool {
    path.contains(PATTERN_CHARACTERS)
}

/// Whether `target` is, character for character, the name of a file that
/// exists. `What to give?.md` is then that one file and not a pattern. Every
/// path and content check still runs on the file it names.
///
/// A name the resolver would trim is not exact. A name that only its pattern
/// characters keep off the credential lists, such as `private.key?`, is no
/// ordinary note either. Both stay a pattern. Windows allows neither `*` nor
/// `?` in a name, so there those stay one too.
pub(super) fn names_existing_file(target: &str, cwd: &Path, home: Option<&Path>) -> bool {
    if target.trim().trim_matches(['\'', '"']) != target
        || (cfg!(windows) && target.contains(['*', '?']))
    {
        return false;
    }
    let plain = target.replace(PATTERN_CHARACTERS, "");
    // Folders spelled without these characters keep their own scope's rules.
    let changed_parts = lowered_parts(Path::new(target))
        .into_iter()
        .filter(|part| has_pattern_characters(part))
        .map(|part| part.replace(PATTERN_CHARACTERS, ""));
    let credential_named = sensitive_path_family(Path::new(&plain)).is_some()
        || changed_parts.into_iter().any(|part| {
            SENSITIVE_SEARCH_BASENAMES.contains(&part.as_str())
                || EXTERNAL_SENSITIVE_PARTS.contains(&part.as_str())
                || credential_named_file(Path::new(&part))
        });
    !credential_named
        && resolve_candidate(target, Some(cwd), home.unwrap_or_else(|| Path::new("")))
            .is_ok_and(|path| path.is_file())
}
