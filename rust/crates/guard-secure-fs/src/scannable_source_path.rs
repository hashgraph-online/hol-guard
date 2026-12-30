use super::{
    classify_source_path, hidden_empty_work_tree_file, hidden_parts_allowed,
    is_source_code_extension, literal_name, lowered_parts, resolve_candidate,
    sensitive_external_filename, sensitive_path_family, SourcePathDecision,
    EXTERNAL_SENSITIVE_PARTS,
};
use crate::credential_store_names::{
    hidden_content_read_allowed, lowered_names, narrow_guidance_rule_owns, own_cache_file_allowed,
};
use std::fs;
use std::path::{Path, PathBuf};

/// Admit an explicit file to independent bounded content review, not execution.
/// Pi-family reads may name ordinary files outside a checkout or through a
/// link. Location and suffix do not establish a content risk. The caller must
/// still descriptor-read the canonical leaf and scan both source and output.
pub fn classify_scannable_source_path(
    target: &str,
    cwd: &Path,
    home: Option<&Path>,
    allow_external: bool,
) -> SourcePathDecision {
    let strict = classify_source_path(target, cwd, home, allow_external);
    // Both reasons are reached only after the scope checks passed. An empty
    // marker such as `.keep` in a work tree holds nothing to leak, and
    // PreToolUse already admits reading it under the same bound.
    if matches!(strict.reason_code, "unsafe_hidden_dir" | "not_source_like") {
        if let Some(candidate) = empty_work_tree_marker(target, cwd, home) {
            return SourcePathDecision::allow("empty_hidden_marker", candidate);
        }
    }
    if strict.allowed || !allow_external {
        return strict;
    }
    let stripped = target.trim().trim_matches(['\'', '"']);
    if stripped.is_empty()
        || stripped.contains('\0')
        || (literal_name::has_pattern_characters(stripped)
            && !literal_name::names_existing_file(target, cwd, home))
    {
        return SourcePathDecision::deny("invalid_explicit_source_path");
    }
    let Ok(lexical) = resolve_candidate(stripped, Some(cwd), home.unwrap_or_else(|| Path::new("")))
    else {
        return SourcePathDecision::deny("unresolved_path");
    };
    let Ok(candidate) = fs::canonicalize(&lexical) else {
        return SourcePathDecision::deny("external_target_not_readable");
    };
    let home_root = home.and_then(|home| fs::canonicalize(home).ok());
    for path in [&lexical, &candidate] {
        let parts = lowered_parts(path);
        if sensitive_path_family(path).is_some()
            || credential_named_file(path)
            || parts
                .iter()
                .any(|part| EXTERNAL_SENSITIVE_PARTS.contains(&part.as_str()))
        {
            return SourcePathDecision::deny("sensitive_basename");
        }
        if !hidden_parts_allowed(&parts)
            && !hidden_empty_work_tree_file(&candidate)
            && !ordinary_hidden_home_file(&lexical, &candidate, home, home_root.as_deref())
        {
            return SourcePathDecision::deny("unsafe_hidden_dir");
        }
    }
    if !candidate.is_file() {
        return SourcePathDecision::deny("not_regular_file");
    }
    SourcePathDecision::allow("scannable_explicit_source_path", candidate)
}

/// A file named for credentials, such as `auth.json` or `api-token.txt`.
/// Source code named for them, such as `auth-session.ts`, implements a
/// credential feature rather than storing one, and its content is scanned
/// like any other file; credential directories still apply to it.
pub(super) fn credential_named_file(path: &Path) -> bool {
    let source_code = path
        .extension()
        .and_then(|value| value.to_str())
        .is_some_and(is_source_code_extension);
    !source_code && sensitive_external_filename(path)
}

fn empty_work_tree_marker(target: &str, cwd: &Path, home: Option<&Path>) -> Option<PathBuf> {
    let stripped = target.trim().trim_matches(['\'', '"']);
    let lexical =
        resolve_candidate(stripped, Some(cwd), home.unwrap_or_else(|| Path::new(""))).ok()?;
    let candidate = fs::canonicalize(&lexical).ok()?;
    (hidden_empty_work_tree_file(&lexical) && hidden_empty_work_tree_file(&candidate))
        .then_some(candidate)
}

/// A file below one hidden directory of the home directory that clears the
/// credential screen PreToolUse applies to the same read: a toolchain's
/// installed package, a shared workflow, a skill's script. Hiddenness is not
/// what makes a path risky; a credential store, a name a token is written
/// under or a tool's own configuration slot is, and those keep refusing here.
///
/// Both spellings must sit below the home directory, so a link cannot present
/// a store elsewhere as an ordinary dot-directory, and the bytes are still
/// descriptor-read and scanned by the caller afterwards.
fn ordinary_hidden_home_file(
    lexical: &Path,
    candidate: &Path,
    home: Option<&Path>,
    home_root: Option<&Path>,
) -> bool {
    let (Some(home), Some(home_root)) = (home, home_root) else {
        return false;
    };
    let Ok(lexical_relative) = lexical.strip_prefix(home) else {
        return false;
    };
    let Ok(candidate_relative) = candidate.strip_prefix(home_root) else {
        return false;
    };
    let lexical_names = lowered_names(lexical_relative);
    let candidate_names = lowered_names(candidate_relative);
    let readable = |names: &[String]| {
        hidden_content_read_allowed(names) || own_cache_file_allowed(names, candidate)
    };
    candidate.is_file()
        && readable(&lexical_names)
        && readable(&candidate_names)
        && !narrow_guidance_rule_owns(&lexical_names)
        && !narrow_guidance_rule_owns(&candidate_names)
}
