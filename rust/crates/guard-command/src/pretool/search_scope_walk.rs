//! The bounded metadata walk behind every search-scope proof.
//!
//! A proof in `search_scope` resolves the root and the host's ignore rules,
//! then hands both to the walk here. The walk models what the searching host
//! would reach: it reads entry metadata, parses ignore files, and never opens
//! a candidate secret. A sensitive file in reach fails the proof and names
//! itself as the blocker; a walk that cannot be bounded fails it outright.

use super::search_pattern_clearance::PatternClearance;
use super::search_scope_budget::charged_include_walk;
use super::search_scope_filter::{Override, SearchFilter};
use super::search_scope_ignore::{
    holds_custom_ignore_file, is_ignored, link_ignored, load_custom_rules, load_ignore_file,
    slash_path, IgnoreRule, IgnoreTiers, ScopeUnproven,
};
use super::search_scope_listing::{inherited_tiers, listing_may_hold, read_listing};
use super::search_scope_plain_skips::PlainSkips;
use super::search_scope_tracked::{Tracked, TrackedFiles};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::Instant;

const MAX_SCOPE_ENTRIES: usize = 20_000;
/// A names-only walk checks only entry metadata and links, never contents,
/// so it may cover an ordinary mid-size repository in full.
const MAX_NAME_SCOPE_ENTRIES: usize = 100_000;
/// The entries an include walk may inspect: as many as a plain recursive
/// walk.
///
/// The include walk inspects entry metadata only, like the plain walk, and it
/// already stops on the shared wall clock in `search_scope_budget`, which is
/// what keeps it inside the evaluation. A lower count bought no time on top of
/// that clock. It only refused ordinary project folders -- a few thousand
/// generated reports beside the documentation an agent searches -- that the
/// clock would have let it finish. A tree too large for either still leaves
/// the reading unproven, which only returns the answer the readings above
/// already reached.
pub(in crate::pretool) const MAX_INCLUDE_SCOPE_ENTRIES: usize = MAX_SCOPE_ENTRIES;
/// Which ignore files a walk honors, matching the host that searches.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Ignores {
    /// Every reachable entry counts.
    None,
    /// ripgrep: repository excludes, `.gitignore`, `.ignore` and `.rgignore`,
    /// and `.git` itself is skipped.
    Ripgrep,
    /// ripgrep with `-g` inclusions, which also reach hidden and ignored
    /// entries. A committed file that is neither is one plain `rg` searches
    /// over the same root, so only the entries the globs add are screened.
    RipgrepGlob,
    /// Only `.gitignore` files at or below the search root, inside a
    /// repository. Ancestor files, repository excludes and a global file rank
    /// below them and can only hide more, so leaving them out keeps the
    /// modeled scope at least as wide as the host's. A higher-ranked
    /// `.ignore` or `.rgignore` could re-include a gitignored file, so any
    /// such file in reach fails the proof.
    Gitignore,
}
const MAX_SCOPE_DEPTH: usize = 64;
const MAX_ANCESTORS: usize = 64;
/// Nested repositories (such as linked worktrees) one walk may enter.
const MAX_NESTED_REPOSITORIES: usize = 8;

/// Locate the enclosing repository so its `.gitignore` files apply, as
/// ripgrep honors them only inside a Git repository.
fn repository_root(root: &Path) -> Option<PathBuf> {
    root.ancestors()
        .take(MAX_ANCESTORS)
        .find(|directory| std::fs::symlink_metadata(directory.join(".git")).is_ok())
        .map(Path::to_path_buf)
}

/// `.ignore` and `.rgignore` rules from every ancestor above the search
/// root, outermost first. ripgrep reads these with or without a repository.
fn ancestor_custom_rules(root: &Path, tiers: &mut IgnoreTiers) -> Result<(), ScopeUnproven> {
    let ancestors: Vec<&Path> = root.ancestors().skip(1).take(MAX_ANCESTORS).collect();
    if root.ancestors().skip(1).nth(MAX_ANCESTORS).is_some() {
        return Err(ScopeUnproven);
    }
    for directory in ancestors.into_iter().rev() {
        load_custom_rules(directory, tiers)?;
    }
    Ok(())
}

/// Repository exclude rules and `.gitignore` files from the repository root
/// down to the search root's parent.
fn ancestor_git_rules(root: &Path, repository: &Path) -> Result<Vec<IgnoreRule>, ScopeUnproven> {
    let mut rules = Vec::new();
    let git_directory = repository.join(".git");
    if std::fs::symlink_metadata(&git_directory).is_ok_and(|metadata| metadata.is_dir()) {
        let base = slash_path(repository).ok_or(ScopeUnproven)?;
        load_ignore_file(
            &git_directory.join("info").join("exclude"),
            &base,
            &mut rules,
        )?;
    }
    let mut chain: Vec<&Path> = root
        .ancestors()
        .skip(1)
        .take_while(|directory| directory.starts_with(repository))
        .collect();
    chain.reverse();
    for directory in chain {
        let base = slash_path(directory).ok_or(ScopeUnproven)?;
        load_ignore_file(&directory.join(".gitignore"), &base, &mut rules)?;
    }
    Ok(rules)
}

/// Whether a name the walk reaches marks credential material.
///
/// A repository keeps its sign-in and token code in `src/lib/auth`,
/// `app/api/auth` or `packages/token`, which the credential-path screen reads
/// as a store. A direct read of a document in one is already admitted as the
/// feature code it is, so a search that reaches the same file is held for
/// nothing: every checkout with a sign-in feature loses `grep` over its own
/// tree. The exemption is the read path's own, with its repository root and
/// its refusal to exempt anything below a home directory that is itself a
/// work tree, so the walk admits exactly what a read of that file would. It
/// relaxes the credential-name screen alone; the sensitive-family screen
/// still runs on every name.
pub(super) fn sensitive_scope_file(path: &Path, home: Option<&str>) -> bool {
    guard_secure_fs::sensitive_path_family(path).is_some()
        || (guard_secure_fs::credential_named_path(path)
            && !super::read_paths::feature_directories::feature_only_credential_name(path, home))
}

/// Whether a link out of the walked root can only ever contribute its own
/// name to a names-only listing.
///
/// A listing names paths it reaches, so a link to a directory is what lets one
/// out: walking it would spell out entries that live outside the root. A link
/// whose target is a regular file reaches no entries at all, so the only name
/// it can produce is the link's own, which is inside the root already. Every
/// Python project has one: `.venv/bin/python` points at the base interpreter,
/// and refusing it would review a recursive listing in any such checkout.
///
/// The target's own name is still held to the sensitive screens, so a link
/// that stands in for a credential file keeps the review.
fn single_outside_name(path: &Path, target: Option<&Path>, home: Option<&str>) -> bool {
    target.is_some_and(|target| {
        target.is_file() && !sensitive_scope_file(path, home) && !sensitive_scope_file(target, home)
    })
}

struct PendingDirectory {
    path: PathBuf,
    /// The directory's path from the search root, empty at the root. A
    /// path-shaped inclusion matches against it.
    relative: String,
    depth: usize,
    tiers: Rc<IgnoreTiers>,
    /// Whether plain `rg` skips this directory as hidden or ignored.
    beyond: bool,
}

/// No link out of the root is proven.
fn no_link(_: &Path, _: &Path) -> bool {
    false
}

/// Walks the modeled search scope. With `names`, the walk models a names-only
/// listing: sensitive names are fine, but every link it walks must resolve
/// inside `root`. When a sensitive file fails the proof, `blocker` names it.
pub(super) fn walk_scope(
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
pub(super) fn walk_rg_glob_scope(
    root: &Path,
    filter: &SearchFilter,
    home: Option<&str>,
    stop: Option<Instant>,
) -> Result<(), ScopeUnproven> {
    walk_scope_inner(
        root,
        filter,
        Ignores::RipgrepGlob,
        false,
        &|_, _| false,
        None,
        false,
        home,
        &mut None,
        None,
        stop,
    )
}

/// [`walk_scope`] for a grep include, under the entry count and the wall
/// clock such a reading is allowed. Nothing is ignored: `grep` reads no
/// ignore file.
pub(super) fn walk_include_scope(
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
pub(super) fn include_scope_proven(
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
    super::search::memoized_proof(proof, || {
        charged_include_walk(key, |deadline| {
            #[cfg(test)]
            super::search::count_walk("include-walk", root);
            walk_include_scope(root, filter, home, deadline).is_ok()
        })
    })
}

/// A content walk where a sensitive file `clearance` proves the pattern
/// cannot match is not a blocker.
pub(super) fn walk_scope_cleared(
    root: &Path,
    filter: &SearchFilter,
    ignores: Ignores,
    clearance: Option<&PatternClearance>,
    home: Option<&str>,
    blocker: &mut Option<PathBuf>,
) -> Result<(), ScopeUnproven> {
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
        None,
        None,
    )
}

/// The unfiltered walk for a host that prints names only, such as Claude
/// `Glob` or Oh My Pi `glob`. A sensitive file still fails the proof, but a
/// committed `Secret` manifest is held only for the values it declares, and a
/// listing prints none of them.
pub(super) fn walk_listing_scope(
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
pub(super) fn walk_scope_with(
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

#[allow(clippy::too_many_arguments)]
fn walk_scope_inner(
    root: &Path,
    filter: &SearchFilter,
    ignores: Ignores,
    names: bool,
    outside_link: &dyn Fn(&Path, &Path) -> bool,
    clearance: Option<&PatternClearance>,
    listing: bool,
    home: Option<&str>,
    blocker: &mut Option<PathBuf>,
    entries: Option<usize>,
    budget: Option<Instant>,
) -> Result<(), ScopeUnproven> {
    let repository = repository_root(root).filter(|_| ignores != Ignores::None);
    let mut tiers = IgnoreTiers::default();
    let ripgrep = matches!(ignores, Ignores::Ripgrep | Ignores::RipgrepGlob);
    if ripgrep {
        if let Some(repository) = &repository {
            tiers.git = ancestor_git_rules(root, repository)?;
        }
        ancestor_custom_rules(root, &mut tiers)?;
    }
    let mut skips = (ignores == Ignores::RipgrepGlob)
        .then(|| PlainSkips::load(root, repository.as_deref(), home));
    if ignores == Ignores::Gitignore
        && root
            .ancestors()
            .take(MAX_ANCESTORS)
            .any(holds_custom_ignore_file)
    {
        return Err(ScopeUnproven);
    }
    let mut pending = vec![PendingDirectory {
        path: root.to_path_buf(),
        relative: filter.base().to_owned(),
        depth: 0,
        tiers: Rc::new(tiers),
        beyond: false,
    }];
    let mut inspected = 0_usize;
    let mut tracked = TrackedFiles::default();
    let mut nested_repositories = 0_usize;
    let scope_entries = entries.unwrap_or(if names {
        MAX_NAME_SCOPE_ENTRIES
    } else {
        MAX_SCOPE_ENTRIES
    });
    let mut entry_limit = scope_entries;
    while let Some(directory) = pending.pop() {
        if directory.depth > MAX_SCOPE_DEPTH {
            return Err(ScopeUnproven);
        }
        let base = slash_path(&directory.path).ok_or(ScopeUnproven)?;
        // The listing, read once, says which ignore and repository entries the
        // directory may hold, so a directory without them costs no lookups.
        // It is read no further than the entry budget could reach, and the
        // other walks proving the same search share it.
        let limit = (entry_limit + scope_entries).saturating_sub(inspected) + 1;
        let listed = read_listing(&directory.path, limit).ok_or(ScopeUnproven)?;
        let children = &listed[..listed.len().min(limit)];
        // A listing names entries and opens none, so a regenerable cache
        // below the root adds nothing it must prove.
        if (names || listing)
            && directory.depth > 0
            && super::search_scope_cache_tag::tagged_cache_directory(&directory.path, root, home)
        {
            continue;
        }
        let holds = |wanted: &str| listing_may_hold(children, wanted);
        // Most directories add no rules, so they share their parent's tiers
        // rather than copying every inherited rule.
        let mut nested = false;
        let mut added = IgnoreTiers::default();
        if repository.is_some() {
            // A nested repository may not inherit outer git rules. Dropping
            // them can only widen the modeled scope.
            if directory.depth > 0
                && holds(".git")
                && std::fs::symlink_metadata(directory.path.join(".git")).is_ok()
            {
                nested = true;
                PlainSkips::enter(&mut skips, &directory.path);
                // The host walks a nested checkout too, so it stays in the
                // proof; each one brings its own entry budget, a few at most.
                nested_repositories += 1;
                if nested_repositories > MAX_NESTED_REPOSITORIES {
                    return Err(ScopeUnproven);
                }
                entry_limit += scope_entries;
            }
            if holds(".gitignore") {
                load_ignore_file(&directory.path.join(".gitignore"), &base, &mut added.git)?;
            }
        }
        let custom = holds(".ignore") || holds(".rgignore");
        if ignores == Ignores::Gitignore && custom && holds_custom_ignore_file(&directory.path) {
            return Err(ScopeUnproven);
        }
        if ripgrep && custom {
            load_custom_rules(&directory.path, &mut added)?;
        }
        let tiers = inherited_tiers(&directory.tiers, nested, added)?;
        for entry in children {
            inspected += 1;
            if inspected > entry_limit || budget.is_some_and(|limit| Instant::now() >= limit) {
                return Err(ScopeUnproven);
            }
            let name = entry.name.to_str().ok_or(ScopeUnproven)?;
            let path = directory.path.join(name);
            // The entry's own kind, as the listing reports it: never follow
            // links or open a candidate secret.
            let file_type = entry.file_type;
            let relative = if directory.relative.is_empty() {
                name.to_string()
            } else {
                format!("{}/{name}", directory.relative)
            };
            if name == ".git" {
                // Ripgrep's walk passes over .git unless an inclusion selects
                // it, a names walk or listing all but a link; a content walk
                // inspects it.
                if !filter.selects_git(name, &relative)
                    && (ripgrep || ((names || listing) && !file_type.is_symlink()))
                {
                    continue;
                }
                // `grep` with name-only includes opens nothing here unless a
                // name below matches, so there is nothing to clear.
                if !names
                    && ignores == Ignores::None
                    && super::search_scope_walk_git::include_opens_nothing(&path, filter, budget)
                {
                    continue;
                }
                // A content walk prints what the entry holds, and the screen
                // below is name-shaped: `.git/config` is an ordinary name, so
                // a remote URL carrying a token, or an `http.extraHeader`,
                // would pass it. The recursive-grep check reads those files,
                // and a path-shaped inclusion must not win what `grep -r`
                // over the same checkout is refused. A listing prints names
                // only, so a selected `.git` is walked like any folder. A
                // link is not walked here, so the symlink screen below
                // decides it.
                if !names
                    && !listing
                    && !file_type.is_symlink()
                    && !std::fs::symlink_metadata(&path)
                        .is_ok_and(|metadata| super::search::safe_git_entry(&path, &metadata))
                {
                    return Err(ScopeUnproven);
                }
            }
            if file_type.is_symlink() {
                // Claude's Grep does not follow links. Still refuse a link
                // whose name or file target is sensitive, in case it would.
                let target = std::fs::canonicalize(&path).ok();
                let escapes = !target.as_deref().is_some_and(|t| t.starts_with(root));
                if names {
                    // A link the ignore rules skip is never walked.
                    let skipped =
                        ignores != Ignores::None && link_ignored(&tiers, &path, target.as_deref())?;
                    if escapes
                        && !skipped
                        && !single_outside_name(&path, target.as_deref(), home)
                        && !target
                            .as_deref()
                            .is_some_and(|target| outside_link(&path, target))
                    {
                        return Err(ScopeUnproven);
                    }
                } else if sensitive_scope_file(&path, home)
                    || target.as_deref().is_some_and(|target| {
                        target.is_file() && sensitive_scope_file(target, home)
                    })
                {
                    // The link itself is what the search would reach, so it
                    // is named the way a sensitive regular file is.
                    *blocker = Some(path);
                    return Err(ScopeUnproven);
                } else if
                // A directory the glob names is searched through that
                // name. A link with the matching name can point at a
                // folder whose own name would not be opened, so the
                // proof cannot skip it.
                target.as_deref().is_some_and(|target| target.is_dir())
                    && matches!(
                        filter.override_for(name, &relative, true),
                        Override::Searched
                    )
                {
                    return Err(ScopeUnproven);
                }
                continue;
            }
            let is_directory = file_type.is_dir();
            if !is_directory && !file_type.is_file() {
                // A socket or pipe has no names to list and no text to search.
                if names {
                    continue;
                }
                return Err(ScopeUnproven);
            }
            let rendered = slash_path(&path).ok_or(ScopeUnproven)?;
            let (searched, selected) = match filter.override_for(name, &relative, is_directory) {
                Override::Skipped => continue,
                Override::Searched => (true, true),
                Override::Undecided => {
                    if ignores != Ignores::None && is_ignored(&tiers, &rendered, is_directory)? {
                        continue;
                    }
                    (is_directory || filter.type_allows(name), false)
                }
            };
            // Only a sensitive file consults it, and a directory hands it
            // down, so a plain file never matches the excludes for it: most
            // entries are such files, and matching every one of them against
            // the global excludes was most of a large walk.
            let beyond = || -> Result<bool, ScopeUnproven> {
                Ok(ignores == Ignores::RipgrepGlob
                    && (directory.beyond
                        || name.starts_with('.')
                        || (selected && is_ignored(&tiers, &rendered, is_directory)?)
                        || PlainSkips::hit(&skips, &rendered, is_directory)))
            };
            if is_directory {
                let beyond = beyond()?;
                pending.push(PendingDirectory {
                    path,
                    relative,
                    depth: directory.depth + 1,
                    tiers: Rc::clone(&tiers),
                    beyond,
                });
            } else if searched
                && !names
                && sensitive_scope_file(&path, home)
                && !(ignores == Ignores::RipgrepGlob
                    && !beyond()?
                    && tracked.committed(&path, false))
                && !match tracked.classify(&path) {
                    Tracked::Clean => true,
                    // A committed `Secret` manifest is held for the values it
                    // declares; a listing or a pattern that cannot occur in it
                    // prints none.
                    Tracked::SecretManifest => {
                        listing
                            || clearance
                                .is_some_and(|clearance| clearance.clears_secret_manifest(&path))
                    }
                    // A committed screenshot is past the document budget by
                    // the nature of what it is, so the walk proves it as an
                    // image instead: its chunk layout, then every byte of it
                    // scanned for text, against the budget images have of
                    // their own.
                    Tracked::Unproven => {
                        tracked.tracked_image(&path)
                            || clearance.is_some_and(|clearance| {
                                clearance.clears_reached(&path, || tracked.committed(&path, true))
                            })
                    }
                }
            {
                *blocker = Some(path);
                return Err(ScopeUnproven);
            }
        }
    }
    Ok(())
}
