//! Shell `grep --include` scope proofs: which files the globs select below a
//! directory operand, and whether any of them is sensitive.

#[path = "search_scope_notes.rs"]
mod notes;
pub(in crate::pretool) use notes::{
    note_tree_proven, rg_note_tree_proven, rg_unverified_root_proven,
};

use super::verified_directory_root;
use crate::pretool::search_pattern_clearance::PatternClearance;
use crate::pretool::search_scope_filter::{Override, SearchFilter};
use crate::pretool::search_scope_walk::{include_scope_proven, walk_scope, Ignores};
use std::path::{Path, PathBuf};

/// Oh My Pi `grep` below `folder`, opening only what a path glob ending in one
/// of `names` selects: the files so named and everything below a folder so
/// named. No ignore file narrows a glob, so hidden and ignored files count.
pub(in crate::pretool) fn path_glob_grep_proven(
    folder: &str,
    names: &[&str],
    home_dir: Option<&str>,
    cwd: Option<&str>,
    clearance: Option<&PatternClearance>,
) -> bool {
    super::listing_root(folder, home_dir, cwd).is_some()
        && SearchFilter::from_path_glob_names(names).is_some_and(|filter| {
            super::filtered_content_search_scope_proven(folder, &filter, home_dir, cwd, clearance)
        })
}

/// Shell `grep` with `--include` globs the name screen cannot clear, such as
/// `*.md` or `*.rs`: true when below each directory root no sensitive file
/// matches one of them.
///
/// An include narrows what `grep` opens and can never widen it: `grep` reads
/// no ignore file and walks hidden entries already, so there is nothing for a
/// glob to re-include. The walk therefore counts every reachable entry.
///
/// A glob holding a separator is left unproven. `grep` matches such a glob
/// against the whole name it reached the file by, which depends on how the
/// operand was spelled, and this walk renders no such path.
pub(in crate::pretool) fn grep_include_scope_proven(
    roots: &[&str],
    globs: &[&str],
    home_dir: Option<&str>,
    cwd: Option<&str>,
) -> bool {
    roots.iter().all(
        |target| match verified_directory_root(target, home_dir, cwd) {
            Some(root) => include_filter(globs, target).is_some_and(|filter| {
                // The filter is built from `globs` alone, so they and the root
                // and home decide the walk.
                crate::pretool::search::memoized_keyed(
                    format!("include\0{root:?}\0{}\0{home_dir:?}", globs.join("\0")),
                    || directory_include_proven(&root, &filter, home_dir),
                )
            }),
            // A root that is a regular file was screened as a path already,
            // and an include can only keep `grep` from opening it.
            None => cwd.is_some_and(|cwd| {
                std::fs::symlink_metadata(Path::new(cwd).join(target))
                    .is_ok_and(|metadata| metadata.is_file())
            }),
        },
    )
}

/// True when the files `globs` select below `root` hold nothing sensitive.
///
/// The recursive walk reads whatever it reaches, so a secret anywhere below
/// the root refuses it. With an include the search opens only the files the
/// globs name, and this proof walks the tree under exactly that filter: a
/// directory is still descended, but a file no glob selects is not read and
/// so cannot be printed. The root must be a directory, because the caller
/// asks this only for a recursive operand.
///
/// Every other reading of the same search answers first and walks the tree to
/// do it, so this one walks under the smaller include budget: a tree too
/// large for it stays unproven and the search keeps the answer those readings
/// reached.
pub(in crate::pretool) fn grep_include_walk_proven(
    root: &str,
    globs: &[&str],
    home_dir: Option<&str>,
    cwd: Option<&str>,
) -> bool {
    let Some(filter) = include_filter(globs, root) else {
        return false;
    };
    verified_directory_root(root, home_dir, cwd).is_some_and(|directory| {
        !crate::pretool::read_paths::inside_agent_state_tree(&directory, home_dir)
            && include_scope_proven(&directory, globs, &filter, home_dir)
    })
}

/// The walk filter for a grep include, or nothing when the globs reach past
/// what it models. A separator makes the glob match against a base this walk
/// does not model, and the implementations differ on what it is.
///
/// Braces are refused because the filter below expands them the way ripgrep
/// does, while both greps match the glob through `fnmatch`, which carries no
/// brace expansion and reads `{` and `}` as the bytes they are. The expansion
/// would stand for a set of names the search never selects, and miss the one
/// name -- the literal spelling -- that it does.
fn include_filter(globs: &[&str], operand: &str) -> Option<SearchFilter> {
    if globs.iter().any(|glob| {
        glob.contains(['/', '\\', '{', '}'])
            || !(matches_only_a_name(glob) || misses_every_rendered_path(glob, operand))
    }) {
        return None;
    }
    SearchFilter::from_rg_inclusions(globs)
}

/// Whether a `--include` glob selects the same files under both `grep`
/// implementations this walk has to answer for.
///
/// GNU grep matches the glob against an entry's name. BSD grep, which is the
/// `grep` macOS ships, matches the name and the whole path it reached the
/// file by, through an `fnmatch` without `FNM_PATHNAME`: a wildcard crosses a
/// separator there, so `--include 'deploy*'` over a `deploy` directory
/// selects `deploy/secrets/id_rsa`, which no name match selects. This walk
/// renders names, not the path the operand spelled.
///
/// Two shapes answer alike under both. A literal name matches no path that
/// holds a separator, and `*` followed by a literal matches a path only when
/// its last component matches too, because the literal carries no separator
/// of its own. Every other wildcard placement needs
/// [`misses_every_rendered_path`] to rule the path match out.
fn matches_only_a_name(glob: &str) -> bool {
    !glob.strip_prefix('*').unwrap_or(glob).contains('*')
}

/// Whether `glob` can match none of the paths `grep` renders below `operand`.
///
/// Every such path starts with the operand as the command spelled it and a
/// separator. A glob that carries no separator of its own and whose literal
/// head disagrees with that prefix matches no path, however its wildcards
/// fall, so only the name match is left and both greps answer alike. This is
/// what keeps `--include 'README*' docs` and `--include '.env.*' tests`
/// readable while `--include 'deploy*' deploy`, where the head does agree,
/// stays unmodeled.
fn misses_every_rendered_path(glob: &str, operand: &str) -> bool {
    let prefix = format!("{}/", operand.trim_end_matches('/'));
    let mut rendered = prefix.chars();
    for character in glob.chars() {
        if matches!(character, '*' | '?' | '[') {
            return false;
        }
        match rendered.next() {
            Some(expected) if expected == character => {}
            // The literal head leaves the prefix behind, so no path below
            // this operand begins the way the glob demands.
            _ => return true,
        }
    }
    // The glob ran out inside the prefix: every rendered path is longer than
    // what it can match.
    true
}

fn directory_include_proven(root: &Path, filter: &SearchFilter, home_dir: Option<&str>) -> bool {
    #[cfg(test)]
    crate::pretool::search::count_walk("include-scope", root);
    !crate::pretool::read_paths::inside_agent_state_tree(root, home_dir)
        && walk_scope(root, filter, Ignores::None, false, home_dir, &mut None).is_ok()
}

/// True when a recursive `grep` of `root`, a user skill tree such as
/// `~/.agents/skills/<skill>`, opens only files a direct read already allows.
///
/// A skill's documents and the scripts beside them are readable one at a
/// time, but the tree sits below a hidden home directory, so every generic
/// walk refused it and `grep -rn TODO ~/.agents/skills/<skill> --include
/// '*.md'` asked while `cat` of each of those documents did not. The walk
/// below follows no link and counts every entry. Each file the include globs
/// select, or every file when there is no include, must be a skill document
/// or script that clears the credential-name and sensitive-family screens. A
/// data file, a hidden file or a key the search would open keeps the review;
/// a file no glob selects is never opened, so it cannot be printed.
///
/// A project keeps skills of its own in the same layout, such as
/// `<checkout>/.agents/skills/<skill>`, so the working directory is a second
/// base the skill roots are measured from. That tree must resolve inside the
/// working directory: a link out of the checkout leaves it reviewed.
pub(in crate::pretool) fn grep_skill_tree_proven(
    root: &str,
    globs: &[&str],
    home_dir: Option<&str>,
    cwd: Option<&str>,
) -> bool {
    let filter = match globs {
        [] => None,
        globs => match include_filter(globs, root) {
            Some(filter) => Some(filter),
            None => return false,
        },
    };
    if !crate::pretool::safe_reads::verified_path_context(home_dir, cwd)
        || root.split(['/', '\\']).any(|part| part == "..")
    {
        return false;
    }
    let candidate = if Path::new(root).is_absolute() {
        PathBuf::from(root)
    } else {
        match cwd {
            Some(cwd) => Path::new(cwd).join(root),
            None => return false,
        }
    };
    let Ok(canonical) = std::fs::canonicalize(candidate) else {
        return false;
    };
    if !canonical.is_dir() {
        return false;
    }
    if note_tree_proven(root, filter.as_ref(), home_dir, cwd) {
        return true;
    }
    let workspace = cwd
        .and_then(|cwd| std::fs::canonicalize(cwd).ok())
        .filter(|cwd| canonical.starts_with(cwd))
        .and_then(|cwd| cwd.to_str().map(str::to_owned));
    let proven = [home_dir, workspace.as_deref()]
        .into_iter()
        .flatten()
        .any(|base| {
            crate::pretool::read_paths::agent_skill_listing_directory(&canonical, Some(base))
                && skill_tree_opens_only_skill_files(&canonical, filter.as_ref(), Some(base))
        });
    proven
}

fn skill_tree_opens_only_skill_files(
    root: &Path,
    filter: Option<&SearchFilter>,
    home_dir: Option<&str>,
) -> bool {
    let mut pending = vec![root.to_path_buf()];
    let mut seen = 0usize;
    while let Some(directory) = pending.pop() {
        let Ok(entries) = std::fs::read_dir(&directory) else {
            return false;
        };
        for entry in entries {
            seen += 1;
            let Ok(entry) = entry else {
                return false;
            };
            // `file_type` reads the entry itself, so a link is seen as one.
            let Ok(kind) = entry.file_type() else {
                return false;
            };
            if seen > 4096 || kind.is_symlink() {
                return false;
            }
            if kind.is_dir() {
                pending.push(entry.path());
                continue;
            }
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                return false;
            };
            // `include_filter` refuses a glob with a separator, so the name
            // alone decides whether the search opens this file.
            let opened = filter
                .is_none_or(|filter| filter.override_for(name, name, false) == Override::Searched);
            if opened && !(kind.is_file() && skill_file_readable(&entry.path(), home_dir)) {
                return false;
            }
        }
    }
    true
}

fn skill_file_readable(path: &Path, home_dir: Option<&str>) -> bool {
    guard_secure_fs::sensitive_path_family(path).is_none()
        && !guard_secure_fs::credential_named_path(path)
        && (crate::pretool::read_paths::agent_skill_document(path, home_dir)
            || crate::pretool::read_paths::agent_skill_script(path, home_dir))
}
