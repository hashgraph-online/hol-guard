//! A search tool pointed at a folder that does not exist.
//!
//! Agents search a folder they expect before checking that it is there:
//! `scripts/release` in a project that keeps its scripts elsewhere, or a
//! build directory that has not been generated yet. The host's `Grep` or
//! `Glob` finds nothing and says so. Every directory proof needs a directory
//! to walk, so the search was reviewed although it could reach no file.
//!
//! The shell already proves the same search: `grep -rn notes scripts/git`
//! and `ls scripts/git` on a missing folder only print an error. The tool
//! takes that screen as it is, so a missing name is allowed where a listing
//! of it would be, and a probe for a credential store such as `~/.aws` keeps
//! its review. A `~` path is left to the directory proofs: the tool does not
//! expand it the way a shell does, and a name that climbs with `..` is left
//! to them too: a harness may tidy it to a different folder than the
//! filesystem resolves. A name inside `.git` is left to the git-state rules.
//! Oh My Pi's own `grep` keeps its missing-path answer: its path may carry a
//! `:N-M` line selector, so a name that does not exist is not proof of
//! nothing to read.

/// True when `target` names nothing, and a listing of it would be allowed.
pub(in crate::pretool) fn absent_search_root(
    target: &str,
    home_dir: Option<&str>,
    cwd: Option<&str>,
) -> bool {
    !target.starts_with('~')
        && !target
            .split(['/', '\\'])
            .any(|part| part == ".." || part == ".git")
        && crate::pretool::listing_reads::absent_listing_operand(
            target,
            crate::pretool::PathContext {
                home_dir,
                cwd,
                ..crate::pretool::PathContext::default()
            },
        )
}
