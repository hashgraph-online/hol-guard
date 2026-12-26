//! Proof for routine Codex `apply_patch` edits.
//!
//! Codex sends the whole patch as `tool_input.command`. That text is an edit
//! description, not a shell command, so it gets its own bounded proof: every
//! header must name an added or updated file that the native file write
//! proof accepts and that is not agent instruction or VCS metadata. A delete
//! is held to those screens and must also name one regular file inside the
//! workspace, which is what the workspace sandbox already lets a plain `rm`
//! take. A rename has a proof of its own in `apply_patch_moves`. Environment
//! selectors, unknown lines and malformed or oversized patches stay unproven.
//!
//! The parser mirrors the grammar of Codex's own streaming `apply_patch`
//! parser, including where it trims lines before matching hunk headers, so
//! every header Codex would act on is a header here too. Any line Codex
//! would not accept as hunk content ends the proof instead of being skipped.

use std::path::{Component, Path};

#[path = "apply_patch_moves.rs"]
mod moves;

pub(super) const MAX_PATCH_TARGETS: usize = 64;
pub(super) const BEGIN_PATCH: &str = "*** Begin Patch";
const END_PATCH: &str = "*** End Patch";
const ADD_FILE: &str = "*** Add File: ";
const UPDATE_FILE: &str = "*** Update File: ";
const DELETE_FILE: &str = "*** Delete File: ";
pub(super) const MOVE_TO: &str = "*** Move to: ";
const END_OF_FILE: &str = "*** End of File";
const AGENT_INSTRUCTION_FILE_NAMES: &[&str] = &[
    "agents.md",
    "claude.md",
    "copilot-instructions.md",
    ".clinerules",
    ".cursorrules",
    ".windsurfrules",
];
const PROTECTED_DIRECTORIES: &[&str] = &[".bzr", ".git", ".hg", ".jj", ".pijul", ".svn", "_darcs"];

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Mode {
    Started,
    AddFile,
    UpdateFile,
    DeleteFile,
    Ended,
}

pub(super) enum Header<'a> {
    Add(&'a str),
    Update(&'a str),
    Delete(&'a str),
    End,
    // Remote environment selectors are never proven.
    Unprovable,
    Content,
}

pub(super) fn header(line: &str) -> Header<'_> {
    if line == END_PATCH {
        Header::End
    } else if let Some(path) = line.strip_prefix(ADD_FILE) {
        Header::Add(path)
    } else if let Some(path) = line.strip_prefix(UPDATE_FILE) {
        Header::Update(path)
    } else if let Some(path) = line.strip_prefix(DELETE_FILE) {
        Header::Delete(path)
    } else if line.starts_with("*** Environment ID:") {
        Header::Unprovable
    } else {
        Header::Content
    }
}

/// One file an `apply_patch` body names, and whether it removes that file.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct PatchTarget {
    pub(super) path: String,
    pub(super) deleted: bool,
}

/// Files an `apply_patch` body adds, updates or deletes, or `None` when the
/// body is not a well-formed patch limited to those operations.
pub(super) fn apply_patch_targets(patch: &str) -> Option<Vec<PatchTarget>> {
    patch_paths(patch, false)
}

/// Every file a well-formed patch names. With `moves`, the destination of a
/// move counts too; without it a move ends the read.
fn patch_paths(patch: &str, moves: bool) -> Option<Vec<PatchTarget>> {
    // The generic extractor already rejects longer strings; keep the same cap.
    if patch.len() > crate::MAX_COMMAND_BYTES || patch.contains('\0') {
        return None;
    }
    let mut lines = patch.trim().lines();
    if lines.next()?.trim() != BEGIN_PATCH {
        return None;
    }
    let mut mode = Mode::Started;
    let mut targets = Vec::new();
    for line in lines {
        if mode == Mode::Ended {
            if line.trim().is_empty() {
                continue;
            }
            return None;
        }
        // Codex matches headers on the trimmed line, except inside an update
        // hunk where only trailing space is removed.
        let candidate = if mode == Mode::UpdateFile {
            line.trim_end()
        } else {
            line.trim()
        };
        let moved = (moves && mode == Mode::UpdateFile)
            .then(|| candidate.strip_prefix(MOVE_TO))
            .flatten();
        let (path, next) = match moved.map_or_else(|| header(candidate), Header::Update) {
            Header::End => {
                mode = Mode::Ended;
                continue;
            }
            Header::Add(path) => (path, Mode::AddFile),
            Header::Update(path) => (path, Mode::UpdateFile),
            Header::Delete(path) => (path, Mode::DeleteFile),
            Header::Unprovable => return None,
            Header::Content => {
                let content = match mode {
                    Mode::AddFile => line.starts_with('+'),
                    Mode::UpdateFile => {
                        candidate == "@@"
                            || candidate.starts_with("@@ ")
                            || candidate == END_OF_FILE
                            || line.is_empty()
                            || line.starts_with([' ', '+', '-'])
                    }
                    // A delete is its header alone.
                    Mode::Started | Mode::DeleteFile | Mode::Ended => false,
                };
                if !content {
                    return None;
                }
                continue;
            }
        };
        if path.trim().is_empty() || targets.len() == MAX_PATCH_TARGETS {
            return None;
        }
        targets.push(PatchTarget {
            path: path.to_owned(),
            deleted: next == Mode::DeleteFile,
        });
        mode = next;
    }
    (mode == Mode::Ended && !targets.is_empty()).then_some(targets)
}

/// True only when every patch target is an ordinary file write that the
/// host Write and Edit tools would also be allowed: the workspace, a linked
/// worktree, the verified home or a private user-owned temporary directory,
/// with home execution-control files and the agent-instruction and VCS names
/// below still reviewed. A file the patch deletes must be a regular file
/// inside the workspace, and so must a file it renames.
pub(super) fn routine_apply_patch(patch: &str, home_dir: Option<&str>, cwd: Option<&str>) -> bool {
    apply_patch_targets(patch)
        .is_some_and(|targets| ordinary_targets(&targets, home_dir, cwd, true))
        || moves::routine_renames(patch, home_dir, cwd)
}

/// True when every file a patch adds, updates, deletes or moves is an ordinary
/// one. A patch that is not proven but passes this still has file content for
/// its body, so it takes a file write review and no command reading.
pub(super) fn ordinary_patch(patch: &str, home_dir: Option<&str>, cwd: Option<&str>) -> bool {
    patch_paths(patch, true).is_some_and(|targets| ordinary_targets(&targets, home_dir, cwd, false))
}

fn ordinary_targets(
    targets: &[PatchTarget],
    home_dir: Option<&str>,
    cwd: Option<&str>,
    proving: bool,
) -> bool {
    let Some(workspace) = cwd.and_then(|root| std::fs::canonicalize(root).ok()) else {
        return false;
    };
    targets.iter().all(|PatchTarget { path, deleted }| {
        let target = path.as_str();
        // Codex resolves patch paths literally against cwd and never expands
        // `~`, so a tilde target would be screened as a different file.
        !target.starts_with('~')
            && (file_write_target(target, home_dir, cwd)
                || super::safe_writes::bounded_native_temporary_write_target(target, home_dir, cwd))
            && !protected_target(target, &workspace, home_dir, cwd)
            && (!proving || !deleted || deletes_workspace_file(target, &workspace))
    })
}

/// Codex opens the name a patch header spells, so `app/[id]/page.tsx` and
/// `$postId.tsx` are names here as they are for the host edit tools. A parent
/// component beside such a name keeps its review.
fn file_write_target(target: &str, home_dir: Option<&str>, cwd: Option<&str>) -> bool {
    if target.contains(['$', '[', ']']) {
        return !target.split(['/', '\\']).any(|part| part == "..")
            && super::safe_writes::bounded_structured_file_write_target(target, home_dir, cwd);
    }
    super::safe_writes::bounded_native_file_write_target(target, home_dir, cwd)
}

/// Whether `target` is one regular file inside the workspace, itself and not
/// a link to it. A file elsewhere, a folder or a missing name keeps the
/// review, as it would for `rm` outside the workspace sandbox.
fn deletes_workspace_file(target: &str, workspace: &Path) -> bool {
    let joined = workspace.join(target);
    joined
        .symlink_metadata()
        .is_ok_and(|metadata| metadata.is_file())
        && super::worktree_writes::canonical_write_target(&joined)
            .is_some_and(|canonical| canonical.starts_with(workspace))
}

pub(super) fn protected_target(
    target: &str,
    workspace: &Path,
    home_dir: Option<&str>,
    cwd: Option<&str>,
) -> bool {
    let supplied = Path::new(target);
    let joined = if supplied.is_absolute() {
        supplied.to_path_buf()
    } else {
        workspace.join(supplied)
    };
    let Some(canonical) = super::worktree_writes::canonical_write_target(&joined) else {
        return true;
    };
    // A plan note has already passed the file-write checks. Exempt only the
    // harness directory at the verified home root. Keep the patch-specific
    // instruction, configuration and VCS screens on the rest of the path.
    if let Some(home) = home_dir.map(Path::new).filter(|_| supplied.is_absolute()) {
        for harness in [".codex", ".claude"] {
            let prefix = Path::new(harness).join("plans");
            if let Ok(note) = supplied.strip_prefix(home.join(&prefix)) {
                let Ok(resolved_home) = std::fs::canonicalize(home) else {
                    return true;
                };
                return resolved_home.join(prefix).join(note) != canonical
                    || !super::safe_writes::plan_note_path(&canonical, &resolved_home)
                    || !super::safe_writes::bounded_native_file_write_target(
                        target, home_dir, cwd,
                    )
                    || protected_name(home)
                    || protected_name(&resolved_home)
                    || protected_name(note);
            }
        }
    }
    // Inside the workspace only its own components count; a registered
    // sibling worktree is checked along its whole path, which fails closed.
    let scope = canonical.strip_prefix(workspace).unwrap_or(&canonical);
    // The name the patch uses counts as much as the file it resolves to, so a
    // link such as `AGENTS.md -> docs/rules.md` still names agent instructions.
    let spelled = cwd
        .and_then(|root| supplied.strip_prefix(root).ok())
        .or_else(|| supplied.strip_prefix(workspace).ok())
        .unwrap_or(supplied);
    protected_name(scope) || protected_name(spelled)
}

pub(super) fn protected_name(path: &Path) -> bool {
    let instruction_file = match path.file_name() {
        Some(name) => name.to_str().is_none_or(|name| {
            AGENT_INSTRUCTION_FILE_NAMES.contains(&name.to_ascii_lowercase().as_str())
        }),
        None => true,
    };
    let mut parts = Vec::new();
    for component in path.components() {
        if let Component::Normal(part) = component {
            let Some(part) = part.to_str() else {
                return true;
            };
            parts.push(part);
        }
    }
    // Harness configuration steers the next agent session, so a patch may
    // not plant it any more than version-control metadata.
    instruction_file
        || crate::harness_config_names::path_parts_protected(parts.iter().copied())
        || parts
            .iter()
            .any(|part| PROTECTED_DIRECTORIES.contains(&part.to_ascii_lowercase().as_str()))
}

#[cfg(test)]
#[path = "apply_patch_writes_tests.rs"]
mod tests;
