//! The seal on a repository's existing Git objects.
//!
//! A run may add objects, as a commit or a fetch does, but it may not
//! remove, rewrite or change the mode of a loose object or of a pack and its
//! index, reverse index or bitmap, and it may not remove or rename the
//! directories that hold them. Hard links are denied to every box. So no
//! object a run started with is lost, and the undo journal does not need to
//! copy them: the sealed snapshot in `guard-undo-journal` leaves out exactly
//! these entries, and must never leave out more than this seal covers.
//!
//! The seal is on the workspace's own `.git` and on a linked worktree's shared
//! one, the two the journal snapshots. Garbage collection and repacking in a
//! box can no longer delete objects, so they warn or fail there. A pack's
//! `.keep`, `.promisor` and `.mtimes` files are not sealed: a fetch adds and
//! removes a `.keep` while it takes in a pack.
//!
//! The seal also keeps the repository's own `post-merge` hook from starting.
//! A fast-forward, merge or pull runs it and Git ignores its status, so it
//! gates nothing; the merge succeeds without it.
use std::path::Path;

use super::{alternatives, ci, regex_rule};
use crate::restricted_command::RestrictedPytestError;

/// Seatbelt regexes have no `{n}` counts, so two digits are spelled out.
const HEX: &str = "[0-9a-fA-F]";
const SEALED: &str = "file-write-unlink file-write-data file-write-mode";

/// The seal rules for the Git directory at `git`.
pub(super) fn rules(git: &Path) -> Result<Vec<String>, RestrictedPytestError> {
    let git = ci(&git.to_string_lossy())?;
    let objects = format!("{git}/{}", ci("objects")?);
    let pack = format!("{objects}/{}", ci("pack")?);
    let extensions = alternatives(&["pack", "idx", "rev", "bitmap"])?;
    let mut rules = vec![
        regex_rule(SEALED, &format!("^{objects}/{HEX}{HEX}/{HEX}+$")),
        regex_rule(
            SEALED,
            &format!("^{pack}/{}{HEX}+[.]({extensions})$", ci("pack-")?),
        ),
    ];
    // One rule per directory: Seatbelt refuses the whole profile when one
    // string reaches 1024 bytes, and each case-folded path is long.
    let fanout = format!("{objects}/{HEX}{HEX}");
    for dir in [&git, &objects, &pack, &fanout] {
        rules.push(regex_rule("file-write-unlink", &format!("^{dir}$")));
    }
    rules.push(regex_rule(
        "process-exec*",
        &format!("^{git}/(.*/)?{}/{}$", ci("hooks")?, ci("post-merge")?),
    ));
    Ok(rules)
}
