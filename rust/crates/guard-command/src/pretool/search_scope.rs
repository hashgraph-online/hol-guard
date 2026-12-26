//! Native search-scope proof for Claude Code's structured `Grep` tool.
//!
//! Claude's `Grep` searches hidden files, honors ignore files, and skips
//! `.git`. A directory search is allowed only after a bounded metadata walk
//! shows that no sensitive file is reachable. Contents are read only for a
//! tracked, sensitive-named file (see `search_scope_tracked`); otherwise only
//! ignore files are parsed. Any ambiguity falls back to normal review.
//!
//! This file resolves each host's search root and the ignore rules that apply
//! to it; `search_scope_walk` owns the walk itself.

use super::search_pattern_clearance::PatternClearance;
use super::search_scope_budget::content_walk_proven;
use super::search_scope_filter::SearchFilter;
use super::search_scope_walk::{
    walk_listing_scope, walk_scope, walk_scope_cleared, walk_scope_with, Ignores,
};
use serde_json::{Map, Value};

#[path = "search_scope_claude.rs"]
mod claude;
pub(super) use claude::{
    claude_glob_scope_proven, claude_grep_directory_scope_proven, glob_selector_names_proven,
};
#[path = "search_scope_devin.rs"]
mod devin;
use devin::{devin_glob_scope_proven, devin_grep_directory_scope_proven};
#[path = "search_scope_grok.rs"]
mod grok;
use grok::grok_grep_directory_scope_proven;
#[path = "search_scope_cursor.rs"]
mod cursor;
use cursor::cursor_grep_directory_scope_proven;
#[path = "search_scope_absent.rs"]
mod absent;
pub(super) use absent::absent_search_root;
#[path = "search_scope_grep_include.rs"]
mod grep_include;
pub(super) use grep_include::{
    grep_include_scope_proven, grep_include_walk_proven, grep_skill_tree_proven, note_tree_proven,
    path_glob_grep_proven, rg_note_tree_proven, rg_unverified_root_proven,
};
use std::cell::Cell;
use std::path::{Path, PathBuf};

/// True when a harness's own search tool provably reaches no sensitive file.
/// Asked before any command reading opens the submission, so it opens its own.
pub(super) fn harness_search_scope_proven(
    harness: &str,
    tool: Option<&str>,
    payload: &Value,
    home_dir: Option<&str>,
    cwd: Option<&str>,
    deadline: Option<std::time::Instant>,
) -> bool {
    let _submission = super::search_scope_budget::begin_submission_budget(deadline);
    super::search_scope_late::observe(|| match (harness, tool) {
        // Qoder sends Claude Code's `Grep` and `Glob` with the same inputs.
        ("claude-code" | "qoder", Some("Grep")) => {
            claude_grep_directory_scope_proven(payload, home_dir, cwd)
        }
        ("claude-code" | "qoder", Some("Glob")) => claude_glob_scope_proven(payload, home_dir, cwd),
        ("devin", Some("grep")) => devin_grep_directory_scope_proven(payload, home_dir, cwd),
        ("devin", Some("glob")) => devin_glob_scope_proven(payload, home_dir, cwd),
        ("grok", Some("Grep" | "grep")) => grok_grep_directory_scope_proven(payload, home_dir, cwd),
        ("cursor", Some("Grep")) => cursor_grep_directory_scope_proven(payload, home_dir, cwd),
        _ => false,
    })
}

/// Links into the main checkout one names-only walk may follow and prove.
const MAX_CHECKOUT_LINK_WALKS: usize = 8;

/// Keys Claude Code documents for `Grep`. Unknown keys could change scope.
const CLAUDE_GREP_KEYS: &[&str] = &[
    "pattern",
    "path",
    "glob",
    "type",
    "output_mode",
    "-i",
    "-n",
    "-o",
    "-A",
    "-B",
    "-C",
    "context",
    "head_limit",
    "offset",
    "multiline",
];

/// Shell `rg` with `-g` inclusions the name screen cannot clear, such as
/// `*.md` or `README*`: true when below each directory root no sensitive
/// file matches one of them. ripgrep searches such a file even when it is
/// hidden or ignored, and the walk inspects every one; a committed file plain
/// `rg` reaches over the same root is not held again. The other globs were
/// screened already and can only add safe files or remove some. A root that
/// is a regular file was screened as a path, and ripgrep reads it whatever
/// the globs say.
///
/// `listing` marks `rg --files`, which prints names and opens no file, so its
/// walk passes over what a names-only listing may: installed dependencies and
/// links to files no glob selects.
pub(super) fn rg_glob_scope_proven(
    roots: &[&str],
    globs: &[&str],
    home_dir: Option<&str>,
    cwd: Option<&str>,
    listing: bool,
) -> bool {
    let Some(filter) = SearchFilter::from_rg_inclusions(globs) else {
        return false;
    };
    roots.iter().all(
        |target| match verified_directory_root(target, home_dir, cwd) {
            Some(root) => {
                // ripgrep matches a path-shaped glob against the path from its
                // match base, the working directory, so the walk renders each
                // entry under the root's own path from there.
                let Some(base) = super::search_scope_glob::glob_match_base(
                    target,
                    &root,
                    filter.is_path_shaped(),
                    verified_directory_root(".", home_dir, cwd).as_deref(),
                ) else {
                    return false;
                };
                // Every reading of the submission asks the same tree with the
                // same globs from the same base, so the walk runs once. Its
                // refusal is kept too: one that ran out of time would run out
                // again for every later reading of the same submission.
                let key = format!(
                    "rg-glob-walk\0{listing}\0{root:?}\0{}\0{base:?}\0{home_dir:?}",
                    globs.join("\0")
                );
                !super::read_paths::inside_agent_state_tree(&root, home_dir)
                    && super::search::memoized_keyed(key, || {
                        #[cfg(test)]
                        super::search::count_walk("rg-glob-walk", &root);
                        super::search_scope_walk::walk_rg_glob_scope(
                            &root,
                            &filter.rooted_at(base),
                            home_dir,
                            listing,
                            super::search_scope_budget::submission_walk_stop(),
                        )
                        .is_ok()
                    })
            }
            None => rg_unverified_root_proven(target, &filter, home_dir, cwd),
        },
    )
}

/// Content search (`grep`) variant of the unfiltered proof. Inside agent-state
/// trees (`~/.agent/skills`, `~/.agent/artifacts`) the per-file rules that
/// deny direct reads do not apply to a directory walk, so the walk must reach
/// only documents a direct read would allow.
///
/// A plain-text `clearance` pattern lets the search through when every
/// sensitive file in reach is one the pattern cannot match: the host prints
/// only matching lines, so such a file adds nothing to its output.
pub(super) fn content_search_scope_proven(
    target: &str,
    home_dir: Option<&str>,
    cwd: Option<&str>,
    clearance: Option<&PatternClearance>,
) -> bool {
    SearchFilter::from_input(&Map::new()).is_some_and(|filter| {
        filtered_content_search_scope_proven(target, &filter, home_dir, cwd, clearance)
    })
}

/// [`content_search_scope_proven`] for a host that opens only the files
/// `filter` selects. Every directory is still entered, hidden and ignored
/// ones included, so a selected file anywhere below the root is screened.
fn filtered_content_search_scope_proven(
    target: &str,
    filter: &SearchFilter,
    home_dir: Option<&str>,
    cwd: Option<&str>,
    clearance: Option<&PatternClearance>,
) -> bool {
    let Some(root) = listing_root(target, home_dir, cwd) else {
        return absent_search_root(target, home_dir, cwd)
            || note_tree_proven(target, Some(filter), home_dir, cwd);
    };
    (!super::read_paths::inside_agent_state_tree(&root, home_dir)
        || super::read_paths::agent_state_tree_holds_only_documents(&root, home_dir))
        && content_walk_proven(&root, filter, Ignores::None, clearance, home_dir)
}

/// Names-only variant for a host that lists the directory, such as Claude
/// `Glob`. No filter or ignore file narrows the scope: any sensitive file the
/// listing could name below the directory fails the proof. It prints names
/// only, so it must never stand in for a content search.
pub(super) fn unfiltered_directory_scope_proven(
    target: &str,
    home_dir: Option<&str>,
    cwd: Option<&str>,
) -> bool {
    match listing_root(target, home_dir, cwd) {
        Some(root) => unfiltered_walk_proven(&root, home_dir),
        None => absent_search_root(target, home_dir, cwd),
    }
}

/// The first sensitive file an unfiltered content search of `target` would
/// reach, relative to the searched folder, when that file is why the search
/// is unproven. Only names are inspected; no candidate file is opened.
pub(super) fn content_search_blocker(
    target: &str,
    home_dir: Option<&str>,
    cwd: Option<&str>,
    clearance: Option<&PatternClearance>,
) -> Option<PathBuf> {
    let root = listing_root(target, home_dir, cwd)?;
    let filter = SearchFilter::from_input(&Map::new())?;
    let mut blocker = None;
    walk_scope_cleared(
        &root,
        &filter,
        Ignores::None,
        clearance,
        home_dir,
        &mut blocker,
    )
    .err()?;
    blocker.and_then(|path| path.strip_prefix(&root).ok().map(Path::to_path_buf))
}

fn unfiltered_walk_proven(root: &Path, home: Option<&str>) -> bool {
    SearchFilter::from_input(&Map::new())
        .is_some_and(|filter| walk_listing_scope(root, &filter, home, None).is_ok())
}

/// The unfiltered content walk, where a sensitive file the `clearance`
/// pattern provably cannot match does not fail the proof.
fn unfiltered_walk_cleared(
    root: &Path,
    clearance: Option<&PatternClearance>,
    home: Option<&str>,
) -> bool {
    SearchFilter::from_input(&Map::new())
        .is_some_and(|filter| content_walk_proven(root, &filter, Ignores::None, clearance, home))
}

/// Oh My Pi `glob` walks below its fixed prefix and returns names only. Below
/// a workspace cwd (not the home directory or an ancestor of it), or in a
/// linked worktree of a repository inside it, that is the listing `find`
/// already gets; anywhere else no sensitive file may be
/// reachable below the prefix. Either way no link may lead the walk out of it.
pub(super) fn omp_glob_scope_proven(
    target: &str,
    home_dir: Option<&str>,
    cwd: Option<&str>,
    gitignore: bool,
) -> bool {
    omp_glob_scope(target, home_dir, cwd, gitignore, true)
}

/// Whether a walk below `target` follows a link out of it.
///
/// A grep whose glob never opens a sensitive file still has to refuse a link
/// that leaves the folder. Outside the session folder the names listing also
/// refuses any sensitive name, which is the right answer for a tool that
/// prints every name and the wrong one for a search that does not open them.
pub(super) fn omp_glob_links_proven(
    target: &str,
    home_dir: Option<&str>,
    cwd: Option<&str>,
) -> bool {
    omp_glob_scope(target, home_dir, cwd, false, false)
}

fn omp_glob_scope(
    target: &str,
    home_dir: Option<&str>,
    cwd: Option<&str>,
    gitignore: bool,
    clean_names_outside_workspace: bool,
) -> bool {
    let Some(root) = listing_root(target, home_dir, cwd) else {
        return false;
    };
    let workspace = cwd.zip(home_dir).and_then(|(cwd, home)| {
        let cwd = std::fs::canonicalize(cwd).ok()?;
        let home = std::fs::canonicalize(home).ok()?;
        (!home.starts_with(&cwd)).then_some(cwd)
    });
    let names_walk = |ignores, outside_link: &dyn Fn(&Path, &Path) -> bool| {
        SearchFilter::from_input(&Map::new()).is_some_and(|filter| {
            walk_scope_with(
                &root,
                &filter,
                ignores,
                true,
                outside_link,
                home_dir,
                &mut None,
                None,
            )
            .is_ok()
        })
    };
    // A linked worktree of a repository inside the workspace holds the same
    // checkout, so its names are the workspace's too.
    let in_workspace = workspace.is_some_and(|cwd| {
        root.starts_with(&cwd)
            || super::worktree_writes::linked_worktree_common_dir(&root)
                .and_then(|common| common.parent().map(Path::to_path_buf))
                .is_some_and(|checkout| checkout.starts_with(&cwd))
    });
    if !in_workspace {
        return (!clean_names_outside_workspace || unfiltered_walk_proven(&root, home_dir))
            && names_walk(Ignores::None, &|_, _| false);
    }
    // A linked worktree often borrows its gitignored dependencies through a
    // link into the main checkout. Without ignore rules the host may list
    // through it, so that target is held to the rules for a walk outside the
    // workspace, or passed over as the dependency or build folder a walk of the
    // checkout itself would pass over. Any other link out still fails.
    let checkout = super::worktree_writes::linked_worktree_common_dir(&root)
        .and_then(|common| common.parent().map(Path::to_path_buf));
    let home = home_dir.and_then(|home| std::fs::canonicalize(home).ok());
    let walks = Cell::new(0_usize);
    let checkout_link = |link: &Path, target: &Path| {
        walks.set(walks.get() + 1);
        walks.get() <= MAX_CHECKOUT_LINK_WALKS
            && checkout
                .as_deref()
                .zip(home.as_deref())
                .is_some_and(|(checkout, home)| {
                    target != checkout
                        && target.starts_with(checkout)
                        && !home.starts_with(checkout)
                })
            && target.to_str().is_some_and(|target| {
                super::safe_reads::bounded_omp_directory_read_target(target, home_dir, cwd)
            })
            && (checkout.as_deref().is_some_and(|checkout| {
                super::search_scope_cache_tag::borrowed_cache_directory(
                    link, target, checkout, home_dir,
                )
            }) || unfiltered_walk_proven(target, home_dir)
                && SearchFilter::from_input(&Map::new()).is_some_and(|filter| {
                    walk_scope(target, &filter, Ignores::None, true, home_dir, &mut None).is_ok()
                }))
    };
    // Without ignore rules the walk covers every entry the host can reach,
    // so it still proves the scope when a `.ignore` file stops the first.
    gitignore && names_walk(Ignores::Gitignore, &|_, _| false)
        || names_walk(Ignores::None, &checkout_link)
}

/// Oh My Pi `grep` variant of [`content_search_scope_proven`]. The host
/// searches hidden files and, unless `gitignore` is false, skips what the
/// repository's `.gitignore` files exclude. Only those files narrow the walk,
/// so a gitignored `.env` stays out of scope while a tracked one fails it.
///
/// A plain-text `clearance` pattern lets the search through when every
/// sensitive file in reach is one the pattern cannot match: the host prints
/// only matching lines, so such a file adds nothing to its output.
pub(super) fn omp_grep_scope_proven(
    target: &str,
    home_dir: Option<&str>,
    cwd: Option<&str>,
    gitignore: bool,
    clearance: Option<&PatternClearance>,
) -> bool {
    listing_root(target, home_dir, cwd).is_some_and(|root| {
        (!super::read_paths::inside_agent_state_tree(&root, home_dir)
            || super::read_paths::agent_state_tree_holds_only_documents(&root, home_dir))
            && if gitignore {
                SearchFilter::from_input(&Map::new()).is_some_and(|filter| {
                    content_walk_proven(&root, &filter, Ignores::Gitignore, clearance, home_dir)
                })
            } else {
                unfiltered_walk_cleared(&root, clearance, home_dir)
            }
    })
}

/// Canonical directory an unfiltered search walks, with `~/` expanded the
/// way the host does. Both the walk and the agent-state gate use this root.
/// The folder a names walk or content walk may start in: one the directory
/// listing proof admits, or one a Claude `Grep` may already search. A listing
/// prints less than a content search of the same folder, so it is never held
/// to a narrower set of starting folders, such as a crate unpacked under
/// `~/.cargo/registry/src`. The walk below still decides what it may reach.
fn listing_root(target: &str, home_dir: Option<&str>, cwd: Option<&str>) -> Option<PathBuf> {
    unfiltered_directory_root(target, home_dir, cwd)
        .or_else(|| verified_directory_root(target, home_dir, cwd))
        .or_else(|| super::search::committed_hidden_search_root(target, home_dir, cwd))
}

fn unfiltered_directory_root(
    target: &str,
    home_dir: Option<&str>,
    cwd: Option<&str>,
) -> Option<PathBuf> {
    if !(super::safe_reads::bounded_omp_directory_read_target(target, home_dir, cwd)
        || super::search::metadata_directory_target(target, home_dir, cwd)
        || super::search::agent_search_root(target, home_dir, cwd))
    {
        return None;
    }
    let candidate = if Path::new(target).is_absolute() {
        super::directory_targets::tmp_alias::unaliased_root(target)
    } else if let Some(stripped) = target.strip_prefix("~/") {
        Path::new(home_dir?).join(stripped)
    } else if target == "~" {
        return None;
    } else {
        Path::new(cwd?).join(target)
    };
    if super::search::unadmitted_link(&candidate, home_dir) {
        return None;
    }
    std::fs::canonicalize(candidate)
        .ok()
        .filter(|root| root.is_dir())
}

/// Whether Grok's camel-case copies of the tool name and input, where both
/// spellings are sent, repeat the snake-case values, and the host did not cut
/// the input short. A copy that differs from the value a proof reads could be
/// the one the host acts on.
pub(super) fn mirrored_input_matches(root: &Map<String, Value>) -> bool {
    let differs = |copy: &str, original: &str| {
        root.get(copy)
            .zip(root.get(original))
            .is_some_and(|(copy, original)| copy != original)
    };
    !differs("toolInput", "tool_input")
        && !differs("toolName", "tool_name")
        && root
            .get("toolInputTruncated")
            .is_none_or(|truncated| truncated == &Value::Bool(false))
}

fn claude_grep_input(payload: &Value) -> Option<&Map<String, Value>> {
    grep_input(payload, false)
}

/// The `Grep` input, with Claude's keys. Grok also sends camel-case copies of
/// the tool name and input; `mirrored` accepts those only when they repeat
/// the snake-case values and the input was not truncated.
fn grep_input(payload: &Value, mirrored: bool) -> Option<&Map<String, Value>> {
    let root = payload.as_object()?;
    // Grok names its tool `grep`; Claude Code names it `Grep`.
    let name = root.get("tool_name").and_then(Value::as_str);
    if name != Some("Grep") && !(mirrored && name == Some("grep")) {
        return None;
    }
    let input = root.get("tool_input")?.as_object()?;
    let unmatched_copy = if mirrored {
        !mirrored_input_matches(root)
    } else {
        root.contains_key("toolInput")
    };
    if unmatched_copy {
        return None;
    }
    // Alternate spellings could carry a second, conflicting input.
    if ["tool_args", "arguments", "input", "parameters"]
        .iter()
        .any(|key| root.contains_key(*key))
    {
        return None;
    }
    if input
        .keys()
        .any(|key| !CLAUDE_GREP_KEYS.contains(&key.as_str()))
    {
        return None;
    }
    input
        .get("pattern")?
        .as_str()
        .filter(|pattern| !pattern.is_empty())?;
    if let Some(mode) = input.get("output_mode") {
        if !matches!(
            mode.as_str(),
            Some("content" | "files_with_matches" | "count")
        ) {
            return None;
        }
    }
    Some(input)
}

fn verified_directory_root(
    target: &str,
    home_dir: Option<&str>,
    cwd: Option<&str>,
) -> Option<PathBuf> {
    if !super::safe_reads::verified_path_context(home_dir, cwd) {
        return None;
    }
    // A recursive search through `..` reaches a sibling tree whose ignore
    // rules were never inspected. A `~` spelling is left out: this root joins
    // it to the working folder, while the host expands it to the home folder.
    if target.starts_with('~')
        || target.split(['/', '\\']).any(|part| part == "..")
        || !(super::safe_reads::bounded_read_target(target, home_dir, cwd, true)
            || super::search::metadata_directory_target(target, home_dir, cwd)
            || super::search::agent_search_root(target, home_dir, cwd))
    {
        return None;
    }
    let candidate = if Path::new(target).is_absolute() {
        super::directory_targets::tmp_alias::unaliased_root(target)
    } else {
        // The shell already resolved its working directory, so a link in the
        // spelling the harness reports, such as macOS's `/tmp`, redirects
        // nothing. Only the target's own components can.
        std::fs::canonicalize(cwd?).ok()?.join(target)
    };
    if super::search::unadmitted_link(&candidate, home_dir) {
        return None;
    }
    let canonical = std::fs::canonicalize(candidate).ok()?;
    canonical.is_dir().then_some(canonical)
}

#[cfg(test)]
#[path = "search_scope_tests.rs"]
mod tests;
