//! Bounded metadata walks for recursive readers (`grep -r`, `ls -R`).
//!
//! `rg` skips hidden and ignored entries by default, so a lexical operand
//! check is enough for it. `grep -r` and `ls -R` visit every entry, so the
//! walk classifies each descendant by metadata only: it never follows links
//! and never opens a file to decide.
//!
//! Descendants are judged by what the program can emit, not by shell syntax.
//! A name containing `[` or `]` is data the program reads itself, not a glob,
//! so framework route directories such as `[slug]` are fine. A hidden entry
//! must be on a short benign list, because recursion would otherwise reach
//! `.env`, `.ssh` or `.git`. A credential-named file is refused unless it is
//! source code, matching `credential_named_path`, or test data below a
//! test-data directory inside the walk; the name is judged on the
//! path below the walk root so a credential-named ancestor of the operand does
//! not poison it, but a credential-named directory inside the tree still
//! blocks its non-source files.
use super::ReadContext;
use crate::pretool::search_pattern_clearance::PatternClearance;
use glob_expand::GlobSearch;
use std::path::PathBuf;
#[path = "glob_expand.rs"]
mod glob_expand;
#[path = "glob_search_cleared.rs"]
mod glob_search_cleared;

#[path = "committed_hidden.rs"]
mod committed_hidden;
#[path = "descendant.rs"]
mod descendant;
#[path = "literal_bracket.rs"]
mod literal_bracket;
#[path = "operand.rs"]
mod operand;

pub(super) use committed_hidden::{committed_hidden, screened_below};
pub(super) use descendant::{descendant_allowed, hidden_allowed};
pub(in crate::pretool) use descendant::{key_file_name, SECRET_EXTENSIONS};
pub(in crate::pretool) use glob_search_cleared::{
    glob_may_name_an_option, glob_surely_matches, safe_glob_search_cleared,
};
pub(in crate::pretool) use literal_bracket::{
    inert_bracket_class, listable_spelling, safe_literal_bracket_listing_target,
    safe_literal_bracket_metadata_target, safe_literal_bracket_read_target,
    safe_literal_bracket_search_target, safe_literal_bracket_tree,
};
use operand::checked_directory;
pub(super) use operand::{expanded_operand, home_relative, real_allowed_directory, HAZARDS};

/// An ordinary repository is already past ten thousand entries — this one
/// counts 11,217 below its own root — so a lower bound decided every search
/// named at a whole tree rather than bounding an unusual one. Refusing to
/// finish looking is not a safety margin: the walk returns false and the
/// search goes to review with nothing proven either way. The walk reads each
/// entry's kind from the listing, so the raised bound costs a `lstat` only
/// where the filesystem leaves that kind unknown.
const MAX_WALK_ENTRIES: usize = 100_000;
const MAX_WALK_DEPTH: usize = 64;
const MAX_GLOB_MATCHES: usize = 256;
const MAX_GLOB_ENTRIES: usize = 20_000;

/// Names-only recursive listing (`ls -R`). `lists_hidden` is the `-a`/`-A`
/// flag. Without it the lister prints no hidden name and descends into no
/// hidden directory, so a hidden entry below the root is not part of what the
/// command can emit. Screening one anyway refused every `ls -R` run inside a
/// repository, because `.git` is hidden and carries no benign-name exemption.
pub(in crate::pretool) fn safe_recursive_listing_target(
    value: &str,
    context: ReadContext<'_>,
    lists_hidden: bool,
) -> bool {
    safe_walk_target(
        value,
        context,
        &[],
        &[],
        WalkReach {
            skip_hidden: !lists_hidden,
            ..WalkReach::default()
        },
        None,
    ) || super::hidden_root::names_only_root_listing(value, context, lists_hidden)
}

/// Names-only recursive listing that reaches every entry, as `du` does.
pub(in crate::pretool) fn safe_recursive_target(value: &str, context: ReadContext<'_>) -> bool {
    safe_recursive_listing_target(value, context, true)
}

/// Recursive content search (`grep -r`, `rg`). Oh My Pi agent-state trees are
/// excluded: the per-file exclusions that deny direct reads there do not
/// apply to a walk, so a search could return a file a direct read denies.
pub(in crate::pretool) fn safe_recursive_search_target(
    value: &str,
    context: ReadContext<'_>,
) -> bool {
    safe_recursive_target_excluding(value, context, &[], &[], false, false)
}

/// A walk whose proof has to cover what the links point at, not only what the
/// walk lists. Two commands need it for different reasons. `diff -r` reads
/// through a link it meets while descending unless it is told not to, so the
/// target's contents reach the output. `cp -r` does not read the target, but
/// it reproduces the link at a new path, and that new name is one no screen
/// has seen; a later read of it would reach whatever the original pointed at.
pub(in crate::pretool) fn safe_recursive_target_through_links(
    value: &str,
    context: ReadContext<'_>,
) -> bool {
    safe_recursive_target_excluding(value, context, &[], &[], false, true)
}

/// `git_metadata` lets a `grep -r` walk read a screened `.git` entry.
/// `follow_links` is `grep -R`, which reads through every link it finds and so
/// must prove what they point at; plain `-r` only follows a link named as an
/// operand.
pub(super) fn safe_recursive_target_excluding(
    value: &str,
    context: ReadContext<'_>,
    excluded_files: &[&str],
    excluded_directories: &[&str],
    git_metadata: bool,
    follow_links: bool,
) -> bool {
    if expanded_operand(value, context).is_some_and(|root| inside_agent_state(&root, context)) {
        return false;
    }
    safe_walk_target(
        value,
        context,
        excluded_files,
        excluded_directories,
        WalkReach {
            git_metadata,
            follow_links,
            skip_hidden: false,
        },
        None,
    )
}

/// [`safe_recursive_target_excluding`] where a sensitive-named file the
/// pattern cannot match does not fail the proof.
pub(super) fn safe_recursive_target_cleared(
    value: &str,
    context: ReadContext<'_>,
    excluded_files: &[&str],
    excluded_directories: &[&str],
    follow_links: bool,
    clearance: &PatternClearance,
) -> bool {
    !expanded_operand(value, context).is_some_and(|root| inside_agent_state(&root, context))
        && safe_walk_target(
            value,
            context,
            excluded_files,
            excluded_directories,
            WalkReach {
                git_metadata: true,
                follow_links,
                skip_hidden: false,
            },
            Some(clearance),
        )
}

pub(in crate::pretool) use super::roots::parent_root_inside_repository;
pub(in crate::pretool) use super::roots::{listing_root_below_home, rg_root_inside_cwd};

#[cfg(test)]
thread_local! {
    /// Paths [`inside_agent_state`] resolved on this thread.
    pub(super) static AGENT_STATE_RESOLVED: std::cell::Cell<usize> =
        const { std::cell::Cell::new(0) };
}

#[cfg(test)]
thread_local! {
    /// Runs once after a glob proof resolves the directory of its named
    /// entries, so a test can replace that directory mid-proof.
    pub(super) static AFTER_ENTRIES_DIRECTORY_RESOLVED: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

pub(super) fn inside_agent_state(path: &std::path::Path, context: ReadContext<'_>) -> bool {
    #[cfg(test)]
    AGENT_STATE_RESOLVED.with(|resolved| resolved.set(resolved.get() + 1));
    std::fs::canonicalize(path).is_ok_and(|canonical| {
        super::super::read_paths::inside_agent_state_tree(&canonical, context.home_dir)
    })
}

/// What a walk is allowed to cross: git metadata, symbolic links, and
/// whether a hidden entry is part of what the command can emit at all.
#[derive(Clone, Copy, Default)]
struct WalkReach {
    git_metadata: bool,
    follow_links: bool,
    skip_hidden: bool,
}

fn safe_walk_target(
    value: &str,
    context: ReadContext<'_>,
    excluded_files: &[&str],
    excluded_directories: &[&str],
    reach: WalkReach,
    clearance: Option<&PatternClearance>,
) -> bool {
    let WalkReach {
        git_metadata,
        follow_links,
        skip_hidden,
    } = reach;
    // A recursive walk through `..` reaches a sibling tree whose ignore rules
    // were never inspected; only the sibling-repository proof admits that.
    if parent_component(value) {
        return false;
    }
    if !super::super::claude_session_outputs::walk_root(value, context.home_dir, context.cwd) {
        return false;
    }
    let Some(root) = expanded_operand(value, context) else {
        return false;
    };
    match (clearance, skip_hidden) {
        (Some(clearance), _) => super::walk_memo::cleared(
            root,
            excluded_files,
            excluded_directories,
            (git_metadata, follow_links, skip_hidden),
            clearance,
        ),
        (None, true) => walk_skipping_hidden(
            root,
            excluded_files,
            excluded_directories,
            git_metadata,
            follow_links,
        ),
        (None, false) => walk(
            root,
            excluded_files,
            excluded_directories,
            git_metadata,
            follow_links,
        ),
    }
}

/// A glob operand that is expanded here, component by component. Every
/// match must be a non-hidden directory entry that clears the same screens as
/// a literal operand, and recursive listings walk each matched directory.
pub(in crate::pretool) fn safe_glob_operand(
    value: &str,
    context: ReadContext<'_>,
    recursive: bool,
) -> bool {
    let Some(matches) = expand_listing_glob(value, context) else {
        return false;
    };
    // With globstar a final `**` also expands to every nested entry, so the
    // matched directories must be proven like a recursive read.
    let final_globstar = value
        .rsplit('/')
        .find(|part| !part.is_empty())
        .is_some_and(|part| part.len() > 1 && part.bytes().all(|byte| byte == b'*'));
    matches.into_iter().all(|path| {
        if recursive || final_globstar {
            walk(path, &[], &[], false, false)
        } else {
            true
        }
    })
}

/// Whether a glob operand with no directory part expands to a name that
/// starts with `-`. The shell hands such a match over as a bare word, so a
/// file called `--files0-from=x` would reach the command as an option.
pub(in crate::pretool) fn glob_matches_option_word(value: &str, context: ReadContext<'_>) -> bool {
    if value.contains('/') {
        return false;
    }
    expand_listing_glob(value, context).is_none_or(|matches| {
        matches.iter().any(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_none_or(|name| name.starts_with('-'))
        })
    })
}

/// An unquoted bracket operand that matches nothing. Bash passes such a word
/// through literally, so `ls app/[slug]` lists the Next.js route directory
/// named `[slug]`; zsh's `nomatch` fails the command instead. The literal
/// directory must clear the quoted-literal screens. A class that could match
/// a leading dot under `dotglob` does not qualify, nor does one holding a
/// range, whose ends the shell compares in the locale's collating sequence,
/// nor syntax this matcher would close at the wrong `]`.
///
/// A `*` or `?` operand qualifies when the strict expansion proves that it
/// matches nothing under any shell option: the program then receives either
/// the literal word, which names no file, or no operand under `nullglob`. So
/// `ls ~/code/app/vite.config.*` probes for an optional file, and
/// `grep -rn KEY ../../*/src/*install*` looks for a file in sibling crates.
pub(in crate::pretool) fn safe_unmatched_glob_operand(
    value: &str,
    context: ReadContext<'_>,
    recursive: bool,
) -> bool {
    unmatched_glob_operand(
        value,
        context,
        recursive,
        glob_expand::expand_glob_matches_strict,
    )
}

/// [`safe_unmatched_glob_operand`] for a listing that prints names and never
/// contents, such as `ls` or `echo`. A pattern led by a literal `.` there
/// stands for hidden names `ls -a` already prints, so `ls eslint.config.*
/// .eslintrc*`, which asks which config file a project keeps, qualifies when
/// nothing matches the hidden spelling. A hidden directory before the pattern
/// is still refused, and a recursive listing keeps the content screen.
pub(in crate::pretool) fn safe_unmatched_listing_glob_operand(
    value: &str,
    context: ReadContext<'_>,
    recursive: bool,
) -> bool {
    if recursive {
        return safe_unmatched_glob_operand(value, context, true);
    }
    unmatched_glob_operand(
        value,
        context,
        false,
        glob_expand::expand_glob_matches_strict_listing,
    )
}

fn unmatched_glob_operand(
    value: &str,
    context: ReadContext<'_>,
    recursive: bool,
    expand: fn(&str, ReadContext<'_>) -> Option<Vec<PathBuf>>,
) -> bool {
    if !value.contains('[') {
        // The literal directory before the first pattern component must be a
        // real directory, so the expansion below walked it rather than
        // nothing. A pattern component above the last is fine: the expansion
        // refuses a link or a hidden name it would descend through.
        let first_pattern = value.find(['*', '?']).unwrap_or(value.len());
        let directory = value[..first_pattern]
            .rsplit_once('/')
            .map_or(".", |(directory, _)| directory);
        let directory = if directory.is_empty() { "/" } else { directory };
        return expanded_operand(directory, context)
            .and_then(|path| std::fs::symlink_metadata(path).ok())
            .is_some_and(|metadata| metadata.is_dir())
            && expand(value, context).is_some_and(|matches| matches.is_empty());
    }
    inert_bracket_class(value, context) && safe_literal_bracket_tree(value, context, recursive)
}

/// No shell option can make `value` match anything, so a program handed the
/// word receives only the literal text or, under `nullglob`, nothing at all.
pub(in crate::pretool) fn glob_matches_nothing(value: &str, context: ReadContext<'_>) -> bool {
    glob_expand::expand_glob_matches_strict(value, context)
        .is_some_and(|matches| matches.is_empty())
}

/// Every path a program could search for the glob root `value`, and whether
/// a case-sensitive shell can match nothing, so that `nullglob` drops the
/// word; `None` when the expansion stopped or refused. The strict list folds
/// case, and so does the shell list for some scopes.
pub(super) fn glob_root_matches(
    value: &str,
    context: ReadContext<'_>,
) -> Option<(Vec<PathBuf>, bool)> {
    let matches = glob_expand::expand_glob_matches_strict(value, context)?;
    let shell = glob_expand::expand_glob_matches(value, context);
    let can_vanish = shell.is_none_or(|found| found.is_empty())
        || glob_expand::shell_list_folds_case(value, context);
    Some((matches, can_vanish))
}

/// Content-search glob operand: every match is walked, and matches inside an
/// Oh My Pi agent-state tree are refused as for a literal search root.
///
/// A glob whose expansion stops only at its cap, such as `src/*.ts` in a
/// directory with more files than it lists, is proven by walking the literal
/// directory it expands below, provided no link sits there: the search then
/// reads no more than a recursive search of that directory, which the same
/// walk admits. A pattern only in the last component proves just the
/// entries it names: `tests/*.py` never opens `tests/fixtures/.env`.
///
/// Each reading of the submission asks the same operand under the same
/// context, so the expansion and its screens run once per evaluation: a
/// glob over a test tree, expanded again for every floor, ran a plain
/// `grep` past the hook's decision budget. Nothing here reads a clock.
///
/// Of the segment's quoted words, the proof asks only whether the operand
/// itself is one, and it never asks whether the command creates nothing. It
/// runs under a context that keeps just those answers, the second as the
/// stricter `false`, and is remembered under every field of that context.
pub(in crate::pretool) fn safe_glob_search_operand(value: &str, context: ReadContext<'_>) -> bool {
    let own_word = [value.to_owned()];
    let quoted = context.literal_words.iter().any(|word| word == value);
    let context = ReadContext {
        literal_words: if quoted { &own_word } else { &[] },
        creates_nothing: false,
        ..context
    };
    let key = format!("glob-search-operand\0{value}\0{context:?}");
    super::walk_memo::memoized_keyed(key, || {
        #[cfg(test)]
        super::walk_memo::count_walk("glob-search-operand", std::path::Path::new(value));
        glob_search_operand_uncached(value, context)
    })
}

fn glob_search_operand_uncached(value: &str, context: ReadContext<'_>) -> bool {
    if !literal_bracket::literal_spelling_searchable(value, context) {
        return false;
    }
    let searched =
        |path: PathBuf| !inside_agent_state(&path, context) && walk(path, &[], &[], false, false);
    match glob_expand::expand_glob_search(value, context) {
        GlobSearch::Matches(matches) => !matches.is_empty() && matches.into_iter().all(searched),
        GlobSearch::Capped(directory) => searched(directory),
        // Each named file meets the screen the directory walk gives it.
        GlobSearch::Entries(directory, entries) => {
            // Every entry is a regular file directly in `directory`, so its
            // canonical path is the directory's with its name joined. A
            // directory of thousands of matches resolves once, not once per
            // match.
            let base = std::fs::canonicalize(&directory).ok();
            #[cfg(test)]
            if let Some(hook) =
                AFTER_ENTRIES_DIRECTORY_RESOLVED.with(|hook| hook.borrow_mut().take())
            {
                hook();
            }
            let screened = entries.into_iter().all(|entry| {
                let agent_state = match (&base, entry.file_name()) {
                    (Some(base), Some(name)) => super::super::read_paths::inside_agent_state_tree(
                        &base.join(name),
                        context.home_dir,
                    ),
                    _ => inside_agent_state(&entry, context),
                };
                descendant_allowed(&entry, &directory, true)
                    && !agent_state
                    && walk(entry, &[], &[], false, false)
            });
            // The names were screened under the path the directory had at
            // the start. A directory replaced since then, for example by a
            // link into agent state, resolves elsewhere now and proves
            // nothing.
            screened && std::fs::canonicalize(&directory).ok() == base
        }
        GlobSearch::Refused => false,
    }
}

pub(super) fn walk(
    root: PathBuf,
    excluded_files: &[&str],
    excluded_directories: &[&str],
    git_metadata: bool,
    follow_links: bool,
) -> bool {
    super::walk_memo::memoized(
        &root,
        excluded_files,
        excluded_directories,
        git_metadata,
        follow_links,
        false,
        || {
            walk_uncached(
                root.clone(),
                excluded_files,
                excluded_directories,
                git_metadata,
                follow_links,
                None,
                false,
            )
        },
    )
}

/// [`walk`] for a lister that never descends into a hidden entry.
pub(super) fn walk_skipping_hidden(
    root: PathBuf,
    excluded_files: &[&str],
    excluded_directories: &[&str],
    git_metadata: bool,
    follow_links: bool,
) -> bool {
    super::walk_memo::memoized(
        &root,
        excluded_files,
        excluded_directories,
        git_metadata,
        follow_links,
        true,
        || {
            walk_uncached(
                root.clone(),
                excluded_files,
                excluded_directories,
                git_metadata,
                follow_links,
                None,
                true,
            )
        },
    )
}

/// `skip_hidden` is for a lister that never descends into a hidden entry, so
/// no hidden name below the root reaches its output and none of them holds
/// the proof. Every visible entry is screened as it is for a walk that reads.
pub(super) fn walk_uncached(
    root: PathBuf,
    excluded_files: &[&str],
    excluded_directories: &[&str],
    git_metadata: bool,
    follow_links: bool,
    clearance: Option<&PatternClearance>,
    skip_hidden: bool,
) -> bool {
    #[cfg(test)]
    if clearance.is_some() {
        super::walk_memo::count_walk("cleared", &root);
    }
    // The third field marks an entry below a directory that only the clearance
    // admitted: its files have ordinary names, so nothing but their content
    // says the pattern cannot match them. The fourth carries the kind the
    // directory listing already reported for the entry.
    let mut pending = vec![(root.clone(), 0_usize, false, None::<std::fs::FileType>)];
    let mut inspected = 0_usize;
    let _documents = crate::pretool::search_scope_tracked::names::document_walk();
    // Inspect metadata only. Never follow links or read a secret to classify it.
    while let Some((path, depth, admitted_below, listed)) = pending.pop() {
        let mut below = admitted_below;
        inspected += 1;
        if inspected > MAX_WALK_ENTRIES || depth > MAX_WALK_DEPTH {
            return false;
        }
        // The directory listing already carried this entry's kind, so reading
        // it there spares a `lstat` per entry. It answers about the link
        // itself, as `symlink_metadata` does, so a symlink is still neither a
        // directory nor a file and still refuses the proof below.
        let kind = match listed {
            Some(kind) => kind,
            None => match std::fs::symlink_metadata(&path) {
                Ok(metadata) => metadata.file_type(),
                Err(_) => return false,
            },
        };
        // Only descendants are excluded: explicit operands and links still
        // require proof. Exact basenames avoid approximating grep's glob rules.
        if depth > 0 {
            let basename = path.file_name().and_then(|name| name.to_str());
            if skip_hidden && basename.is_some_and(|name| name.starts_with('.')) {
                // A `.git` pointer may name a visible folder of this tree as
                // its administrative folder; its own folder stays hidden.
                if basename == Some(".git")
                    && !kind.is_dir()
                    && super::git_admin::pointer_overlaps(&path, &root)
                {
                    return false;
                }
                continue;
            }
            if basename.is_some_and(|name| {
                (kind.is_dir() && excluded_directories.contains(&name))
                    || (kind.is_file() && excluded_files.contains(&name))
            }) {
                continue;
            }
            if git_metadata && basename == Some(".git") {
                // A repository's own metadata directory is screened entry by
                // entry, which needs the rest of what `lstat` answers.
                let Ok(metadata) = std::fs::symlink_metadata(&path) else {
                    return false;
                };
                match super::git_metadata::safe_git_entry(&path, &metadata) {
                    true => continue,
                    false => return false,
                }
            }
            if !descendant_allowed(&path, &root, kind.is_file()) {
                // The name alone holds the search; a clearance may admit it.
                // Only a name the screen refused reaches here, so reading the
                // rest of its metadata leaves the ordinary entry as it was.
                let Ok(metadata) = std::fs::symlink_metadata(&path) else {
                    return false;
                };
                if !clearance.is_some_and(|clearance| clearance.admits(&path, &metadata)) {
                    return false;
                }
                if metadata.is_file() {
                    continue;
                }
                below = true;
            } else if admitted_below && kind.is_file() {
                // Below an admitted directory every file clears on its own.
                if !clearance.is_some_and(|clearance| clearance.clears(&path)) {
                    return false;
                }
                continue;
            }
        }
        if kind.is_dir() {
            let Ok(entries) = std::fs::read_dir(&path) else {
                return false;
            };
            for entry in entries {
                let Ok(entry) = entry else { return false };
                if pending.len() + inspected >= MAX_WALK_ENTRIES {
                    return false;
                }
                let Ok(entry_kind) = entry.file_type() else {
                    return false;
                };
                pending.push((entry.path(), depth + 1, below, Some(entry_kind)));
            }
        } else if !kind.is_file() {
            // A recursive tool lists a link without reading through it unless
            // it was asked to dereference one. The name was screened above;
            // the target belongs to whatever tree owns it, which this walk has
            // not proven. An operand named on the command line is followed by
            // every such tool, so it still needs proof of its own.
            //
            // Only a link is listed rather than read. A FIFO, socket or device
            // is an entry a search can be told to read in place, and what comes
            // back is not a file this walk could have proven, so it refuses.
            if follow_links || depth == 0 || !kind.is_symlink() {
                return false;
            }
        }
    }
    true
}

/// [`glob_expand::expand_glob_matches_listing`] with at least one match.
pub(super) fn expand_listing_glob(value: &str, context: ReadContext<'_>) -> Option<Vec<PathBuf>> {
    glob_expand::expand_glob_matches_listing(value, context).filter(|matches| !matches.is_empty())
}

pub(super) fn parent_component(value: &str) -> bool {
    value.split(['/', '\\']).any(|part| part == "..")
}
