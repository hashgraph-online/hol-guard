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
    let relative = match note {
        Some(relative) => relative,
        None => KNOWN_AGENT_DOC_ROOTS
            .iter()
            .find_map(|root| lexical.strip_prefix(home.join(root)).ok())
            .filter(|_| extension == "md")?,
    };
    if contains_symlink_component(&lexical)
        || crate::credential_directory_path(relative)
        || relative.components().any(|component| match component {
            Component::Normal(value) => {
                value.to_string_lossy().starts_with('.')
                    || sensitive_external_filename(Path::new(value))
            }
            _ => true,
        })
    {
        return None;
    }
    let real = fs::canonicalize(lexical).ok()?;
    real.is_file().then_some(real)
}
