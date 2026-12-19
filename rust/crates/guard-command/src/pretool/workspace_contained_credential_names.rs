//! A read of a file named like a credential store stays at review.
//!
//! The workspace sandbox withholds a fixed set of credential paths (`.env`,
//! `*.key`, `.npmrc` and the like). Guard's read review also holds files
//! whose names say they carry a token or a secret, such as
//! `brand-github-token.txt` or `secrets/prod.yaml`. Those are not on the
//! sandbox's list, so routing the review into the sandbox would let the
//! contained run open the file the review was holding.
use crate::pretool::workspace_contained::links::glob::{pattern, shell_words};
use crate::CanonicalCommandV1;
use std::path::Path;

/// Whether any operand of the command names an existing file or folder whose
/// name marks it as a credential store. Only operands that exist under the
/// working directory count, so a search pattern such as `token` does not.
pub(super) fn names_credential_path(model: &CanonicalCommandV1, cwd: &Path) -> bool {
    model.segments.iter().any(|segment| {
        segment.arguments.iter().any(|argument| {
            let value = argument
                .strip_prefix('-')
                .and_then(|flag| flag.split_once('=').map(|(_, value)| value))
                .unwrap_or(argument);
            credential_word(value, cwd)
        })
    })
}

/// Whether one word names a credential store once the shell has expanded it.
/// A wildcard reaches the command as the entries it matches, so each entry
/// is checked. When the expansion cannot be read in full, or the word holds
/// a brace list, the targets are unknown and the review stays.
fn credential_word(value: &str, cwd: &Path) -> bool {
    if brace_list(value) {
        return true;
    }
    if !pattern(value) {
        return credential_operand(value, cwd);
    }
    match shell_words(value, cwd) {
        Some(words) => words.iter().any(|word| credential_operand(word, cwd)),
        None => true,
    }
}

/// A brace list such as `token.{txt,md}` or `{1..3}` that the shell turns
/// into several names. `{}` alone, as `find -exec` passes it, is not one, and
/// a word with whitespace is quoted program text rather than a path.
fn brace_list(value: &str) -> bool {
    value != "{}"
        && !value.contains(char::is_whitespace)
        && value.split_once('{').is_some_and(|(_, rest)| {
            rest.split_once('}')
                .is_some_and(|(inner, _)| inner.contains(',') || inner.contains(".."))
        })
}

fn credential_operand(value: &str, cwd: &Path) -> bool {
    if value.is_empty() || value.starts_with('-') {
        return false;
    }
    let path = Path::new(value);
    let resolved = if path.is_absolute() {
        path.to_path_buf()
    } else {
        cwd.join(path)
    };
    let Ok(real) = std::fs::canonicalize(&resolved) else {
        return false;
    };
    let root = std::fs::canonicalize(cwd).unwrap_or_else(|_| cwd.to_path_buf());
    // The name screen reads the path below the workspace, so a credential
    // word in a parent directory's name does not count, and a tracked,
    // secret-free document named for a feature is read like any other file,
    // exactly as the read review treats it.
    let named = |candidate: &Path| guard_secure_fs::credential_named_path(candidate);
    (named(resolved.strip_prefix(cwd).unwrap_or(&resolved))
        || named(real.strip_prefix(&root).unwrap_or(&real)))
        && !crate::pretool::search_scope_tracked::names::tracked_document(&real, cwd.to_str())
}
