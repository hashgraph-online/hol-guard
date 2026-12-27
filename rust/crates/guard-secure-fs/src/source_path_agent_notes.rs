//! Agent-kept documents under the verified home: plan and memory notes, and
//! the Markdown artifacts agents write beside them.

use super::names::{AGENT_NOTE_EXTENSIONS, AGENT_NOTE_ROOTS, KNOWN_AGENT_DOC_ROOTS};
use super::sensitive_external_filename;
use crate::{contains_symlink_component, resolve_candidate};
use std::fs;
use std::path::{Component, Path, PathBuf};

pub(super) fn known_artifact_doc_path(target: &str, home: &Path) -> Option<PathBuf> {
    let lexical = resolve_candidate(target, None, home).ok()?;
    let extension = lexical
        .extension()
        .and_then(|extension| extension.to_str())
        .unwrap_or_default();
    // Plan and memory roots keep the same note formats the PreToolUse read
    // allowance admits; the artifact roots keep Markdown only.
    let note = AGENT_NOTE_ROOTS
        .iter()
        .find_map(|root| lexical.strip_prefix(home.join(root)).ok())
        .filter(|_| AGENT_NOTE_EXTENSIONS.contains(&extension));
    // A plan note takes the PreToolUse allowance's own checks: credential
    // folders by `credential_directory_path` and the file by its name, so a
    // folder such as `auth-service` reads the same at both points. The
    // artifact roots keep their own per-folder name check unchanged.
    let (relative, leaf_only) = match note {
        Some(relative) => (relative, true),
        None => (
            KNOWN_AGENT_DOC_ROOTS
                .iter()
                .find_map(|root| lexical.strip_prefix(home.join(root)).ok())
                .filter(|_| extension == "md")?,
            false,
        ),
    };
    let parts = relative.components().count();
    if contains_symlink_component(&lexical)
        || (leaf_only && crate::credential_directory_path(relative))
        || relative
            .components()
            .enumerate()
            .any(|(index, component)| match component {
                Component::Normal(value) => {
                    value.to_string_lossy().starts_with('.')
                        || ((!leaf_only || index + 1 == parts)
                            && sensitive_external_filename(Path::new(value)))
                }
                _ => true,
            })
    {
        return None;
    }
    let real = fs::canonicalize(lexical).ok()?;
    real.is_file().then_some(real)
}
