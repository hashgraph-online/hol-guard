//! Agent planning and memory notes in the verified user home:
//! `~/.codex/plans/**`, `~/.codex/memories/**`, `~/.claude/plans/**` and
//! `~/.grok/memory-v2/**`. Agents keep Markdown, plain text and JSON evidence
//! there, and the queries, scripts and data files a plan works through, such
//! as `matched-cohort.sql` or `github-reach.mjs`. Reading one prints text the
//! agent wrote. Auth material, config and sessions live elsewhere under
//! `.codex`, `.claude` and `.grok` and stay guarded, logs and transcripts can
//! echo tool output and are not on the list, and the caller has already
//! refused credential names and sensitive families.

use super::{canonical_root, plain, under, visible_components};

/// The home-relative directories that hold agent planning and memory notes.
pub(in crate::pretool) const AGENT_NOTE_ROOTS: [&str; 4] = [
    ".codex/plans",
    ".codex/memories",
    ".claude/plans",
    ".grok/memory-v2",
];

/// The text a plan keeps: notes, evidence and data, and the source files it
/// works through. Logs, transcripts and line-delimited session records are
/// not on the list, since they can carry tool output verbatim.
const NOTE_EXTENSIONS: [&str; 18] = [
    "md", "txt", "json", "csv", "tsv", "sql", "js", "mjs", "cjs", "ts", "mts", "cts", "tsx", "jsx",
    "py", "sh", "yaml", "yml",
];

pub(in crate::pretool) fn codex_notes_document(
    canonical: &std::path::Path,
    home_dir: Option<&str>,
) -> bool {
    let canonical: &std::path::Path = &plain(canonical);
    let Some(home) = home_dir.and_then(canonical_root) else {
        return false;
    };
    if canonical
        .extension()
        .and_then(|extension| extension.to_str())
        .is_none_or(|extension| !NOTE_EXTENSIONS.contains(&extension))
    {
        return false;
    }
    AGENT_NOTE_ROOTS.iter().any(|name| {
        let root = under(&home, name);
        crate::runtime_read_paths::canonicalize_text(&root).is_ok_and(|resolved| resolved == root)
            && canonical.strip_prefix(&root).is_ok_and(|relative| {
                visible_components(relative).is_some_and(|parts| !parts.is_empty())
                    // The name check skips source files, so a script kept in a
                    // `secrets` or other credential folder is refused here.
                    && !guard_secure_fs::credential_directory_path(relative)
                    // The same skip lets a credential-named script such as
                    // `github-token.py` through, so the leaf is checked too.
                    && !guard_secure_fs::sensitive_external_filename(canonical)
                    // The word split above reads `id_ecdsa_backup` as `id`,
                    // `ecdsa` and `backup`, so a key named for its algorithm
                    // is matched before the split.
                    && !compound_key_name(canonical)
            })
    })
}

/// Key names written as two words, matched as whole words of the stem.
const COMPOUND_KEY_NAMES: [&str; 5] = ["id_dsa", "id_ecdsa", "id_ed25519", "id_rsa", "private_key"];

fn compound_key_name(canonical: &std::path::Path) -> bool {
    let stem = canonical
        .file_stem()
        .and_then(|value| value.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase()
        .replace(['-', '.'], "_");
    let stem = format!("_{stem}_");
    COMPOUND_KEY_NAMES
        .iter()
        .any(|name| stem.contains(&format!("_{name}_")))
}

/// A plan, memory or evidence file an agent keeps in its home notes folders,
/// under the same extension and credential screens PreToolUse applies to
/// reading it. PostToolUse uses this to admit the same file to its full
/// content scan.
pub fn proven_agent_notes_document(canonical: &std::path::Path, home_dir: Option<&str>) -> bool {
    codex_notes_document(canonical, home_dir)
}
