//! Entry points and shared budgets for the bounded search-scope walk.

use super::{walk_scope_inner, Ignores, MAX_INCLUDE_SCOPE_ENTRIES};
use crate::pretool::search;
use crate::pretool::search_pattern_clearance::PatternClearance;
use crate::pretool::search_scope_budget::{self, charged_include_walk, MAX_NAME_SCOPE_ENTRIES};
use crate::pretool::search_scope_filter::SearchFilter;
use crate::pretool::search_scope_ignore::ScopeUnproven;
use std::path::{Path, PathBuf};
use std::time::Instant;

/// No link out of the root is proven.
fn no_link(_: &Path, _: &Path) -> bool {
    false
}

/// Walks the modeled search scope. With `names`, the walk models a names-only
/// listing: sensitive names are fine, but every link it walks must resolve
/// inside `root`. When a sensitive file fails the proof, `blocker` names it.
pub(in crate::pretool) fn walk_scope(
    root: &Path,
    filter: &SearchFilter,
    ignores: Ignores,
    names: bool,
    home: Option<&str>,
    blocker: &mut Option<PathBuf>,
) -> Result<(), ScopeUnproven> {
    walk_scope_with(root, filter, ignores, names, &no_link, home, blocker, None)
}

/// [`walk_scope`] for ripgrep's inclusion globs, which also stops at `stop`.
pub(in crate::pretool) fn walk_rg_glob_scope(
    root: &Path,
    filter: &SearchFilter,
    home: Option<&str>,
    listing: bool,
    stop: Option<Instant>,
) -> Result<(), ScopeUnproven> {
    walk_scope_inner(
        root,
        filter,
        Ignores::RipgrepGlob,
        false,
        &|_, _| false,
        None,
        listing,
        home,
        &mut None,
        None,
        stop,
    )
}

/// [`walk_scope`] for a grep include, under the entry count and the wall
/// clock such a reading is allowed. Nothing is ignored: `grep` reads no
/// ignore file.
pub(in crate::pretool) fn walk_include_scope(
    root: &Path,
    filter: &SearchFilter,
    home: Option<&str>,
    budget: Instant,
) -> Result<(), ScopeUnproven> {
    walk_scope_inner(
        root,
        filter,
        Ignores::None,
        false,
        &|_, _| false,
        None,
        false,
        home,
        &mut None,
        Some(MAX_INCLUDE_SCOPE_ENTRIES),
        Some(budget),
    )
}

/// [`walk_include_scope`], answered once per evaluation for a given root,
/// glob set and home.
///
/// `globs` names the same files the caller built `filter` from; it is the
/// spelling this evaluation remembers the answer under.
pub(in crate::pretool) fn include_scope_proven(
    root: &Path,
    globs: &[&str],
    filter: &SearchFilter,
    home: Option<&str>,
) -> bool {
    let key = (
        root.to_path_buf(),
        globs.join("\u{0}"),
        home.map(str::to_owned),
    );
    // The budget's own answers last one evaluation entry. A proof stands for
    // the whole submission: the envelope passes and floors that re-read the
    // command outside that entry ask the same tree, and walking it again for
    // each of them is what ran the hook's decision budget out.
    let proof = format!("include-walk\0{:?}\0{}\0{:?}", key.0, key.1, key.2);
    search::memoized_proof(proof, || {
        charged_include_walk(key, |deadline| {
            #[cfg(test)]
            search::count_walk("include-walk", root);
            walk_include_scope(root, filter, home, deadline).is_ok()
        })
    })
}

/// A content walk where a sensitive file `clearance` proves the pattern
/// cannot match is not a blocker.
/// Under the hook's clock the clock ends it, as unproven; with none, a lower count does.
pub(in crate::pretool) fn walk_scope_cleared(
    root: &Path,
    filter: &SearchFilter,
    ignores: Ignores,
    clearance: Option<&PatternClearance>,
    home: Option<&str>,
    blocker: &mut Option<PathBuf>,
) -> Result<(), ScopeUnproven> {
    let stop = search_scope_budget::submission_walk_stop();
    walk_scope_inner(
        root,
        filter,
        ignores,
        false,
        &|_, _| false,
        clearance,
        false,
        home,
        blocker,
        stop.map(|_| MAX_NAME_SCOPE_ENTRIES),
        stop,
    )
}

/// The unfiltered walk for a host that prints names only, such as Claude
/// `Glob` or Oh My Pi `glob`. A sensitive file still fails the proof, but a
/// committed `Secret` manifest is held only for the values it declares, and a
/// listing prints none of them.
pub(in crate::pretool) fn walk_listing_scope(
    root: &Path,
    filter: &SearchFilter,
    home: Option<&str>,
    stop: Option<Instant>,
) -> Result<(), ScopeUnproven> {
    walk_scope_inner(
        root,
        filter,
        Ignores::None,
        false,
        &|_, _| false,
        None,
        true,
        home,
        &mut None,
        None,
        stop,
    )
}

/// [`walk_scope`], where a names-only walk also accepts a link out of `root`
/// that `outside_link` proves from the link and its canonical target.
#[allow(clippy::too_many_arguments)]
pub(in crate::pretool) fn walk_scope_with(
    root: &Path,
    filter: &SearchFilter,
    ignores: Ignores,
    names: bool,
    outside_link: &dyn Fn(&Path, &Path) -> bool,
    home: Option<&str>,
    blocker: &mut Option<PathBuf>,
    stop: Option<Instant>,
) -> Result<(), ScopeUnproven> {
    walk_scope_inner(
        root,
        filter,
        ignores,
        names,
        outside_link,
        None,
        false,
        home,
        blocker,
        None,
        stop,
    )
}
