//! `rg --hidden` over hidden files the repository has committed.
//!
//! Agents search with `rg -n --hidden --glob '!.git' NAME .` so a rename also
//! reaches `.github/` workflows and dotfile configuration. `--hidden` reaches
//! hidden files, and a hidden file can be a local secret, so the search kept
//! its review. It still honours ignore files, though, so the files it adds
//! are exactly the hidden ones no ignore rule excludes. When each of those is
//! a small committed file the secret detector finds clean, the search prints
//! nothing `git show` would not, and it may run in the workspace sandbox.
//!
//! The walk answers "keeps review" wherever it is unsure, the same way the
//! inclusion-glob walk does: `.git` must be excluded by an exclusion glob,
//! because ripgrep searches it under `--hidden` and its configuration can hold
//! credentials; an entry an ignore rule both excludes and keeps, or a rule it
//! cannot read, counts as searched; and a tree too large for the entry budget
//! or the hook clock keeps review.

use std::path::{Path, PathBuf};
use std::rc::Rc;

use super::{ancestor_rules, in_repository, IgnoreFile, RuleHits, MAX_ANCESTORS, MAX_INSPECTED};
use crate::pretool::search_scope_glob::expand_braces;
use crate::pretool::search_scope_tracked::TrackedFiles;

/// Whether `rg --hidden` over `roots` could print a hidden file that is not a
/// clean committed one, or search `.git`. `exclusions` are the exclusion globs
/// without their leading `!`.
pub(super) fn reaches_unproven_hidden_file(
    roots: &[PathBuf],
    cwd: &Path,
    exclusions: &[String],
) -> bool {
    let key = format!(
        "rg-hidden-walk\0{roots:?}\0{cwd:?}\0{}",
        exclusions.join("\0")
    );
    !crate::pretool::search::memoized_keyed(key, || {
        let stop = crate::pretool::search_scope_budget::submission_walk_stop();
        !walk(roots, cwd, exclusions, stop)
    })
}

struct Pending {
    directory: PathBuf,
    hidden: bool,
    in_repository: bool,
    rules: Rc<Vec<Rc<IgnoreFile>>>,
}

fn walk(
    roots: &[PathBuf],
    cwd: &Path,
    exclusions: &[String],
    stop: Option<std::time::Instant>,
) -> bool {
    let out_of_time = || stop.is_some_and(|stop| std::time::Instant::now() >= stop);
    let mut tracked = TrackedFiles::default();
    let mut inspected = 0_usize;
    let mut pending = Vec::new();
    for root in roots {
        if root.ancestors().nth(MAX_ANCESTORS).is_some() {
            return true;
        }
        let Some(rules) = ancestor_rules(root) else {
            return true;
        };
        // A root inside a hidden directory searches hidden files throughout.
        let hidden = root
            .strip_prefix(cwd)
            .map(|relative| {
                relative
                    .components()
                    .any(|part| part.as_os_str().to_string_lossy().starts_with('.'))
            })
            .unwrap_or(true);
        pending.push(Pending {
            directory: root.clone(),
            hidden,
            in_repository: in_repository(root),
            rules: Rc::new(rules),
        });
    }
    while let Some(current) = pending.pop() {
        if out_of_time() {
            return true;
        }
        let Ok(entries) = std::fs::read_dir(&current.directory) else {
            return true;
        };
        let Some(local) = IgnoreFile::read(&current.directory, current.in_repository) else {
            return true;
        };
        let rules = if local.rules.is_empty() {
            Rc::clone(&current.rules)
        } else {
            let mut rules = (*current.rules).clone();
            rules.push(Rc::new(local));
            Rc::new(rules)
        };
        for entry in entries {
            inspected += 1;
            if inspected > MAX_INSPECTED || out_of_time() {
                return true;
            }
            let Ok(entry) = entry else {
                return true;
            };
            let Ok(kind) = entry.file_type() else {
                return true;
            };
            // ripgrep does not follow links without `--follow`.
            if kind.is_symlink() {
                continue;
            }
            let path = entry.path();
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if name == ".git" {
                if excludes_git(&path, cwd, kind.is_dir(), exclusions) {
                    continue;
                }
                return true;
            }
            let hits = RuleHits::of(&rules, &path, &name, kind.is_dir());
            // Skipped only when a rule excludes it and none keeps it or could
            // not be read, so the walk reads more rather than less.
            if hits.excluded && !hits.kept && !hits.unreadable {
                continue;
            }
            let hidden = current.hidden || name.starts_with('.');
            if kind.is_dir() {
                pending.push(Pending {
                    directory: path,
                    hidden,
                    in_repository: current.in_repository,
                    rules: Rc::clone(&rules),
                });
            } else if hidden && !tracked.non_secret(&path) {
                return true;
            }
        }
    }
    false
}

/// Whether an exclusion glob keeps ripgrep out of this `.git` directory and
/// everything inside it. Only the spellings that provably cover all of it
/// count: `.git` and `**/.git` (the name anywhere), `**/.git/**` (everything
/// below one anywhere) and, for the `.git` at the top of the working
/// directory, `/.git`, `.git/` and `.git/**`. A glob that merely matches some
/// names inside it, such as `.git/?` or `.git/[!c]*`, leaves `.git/config`
/// searched, and so does a glob the matcher cannot expand.
fn excludes_git(path: &Path, cwd: &Path, is_dir: bool, exclusions: &[String]) -> bool {
    let top = path
        .strip_prefix(cwd)
        .is_ok_and(|relative| relative == Path::new(".git"));
    exclusions.iter().any(|exclusion| {
        let Ok(alternatives) = expand_braces(exclusion) else {
            return false;
        };
        alternatives.iter().any(|alternative| {
            // `\.git` escapes the dot, which then matches only itself.
            let alternative = alternative.replace("\\.", ".");
            let anchored = alternative.starts_with('/');
            let directory_only = alternative.ends_with('/');
            if directory_only && !is_dir {
                return false;
            }
            // Strip at most one anchor and one directory suffix. Repeated
            // separators are not equivalent exclusions in ripgrep.
            let pattern = alternative.strip_prefix('/').unwrap_or(&alternative);
            let pattern = pattern.strip_suffix('/').unwrap_or(pattern);
            match pattern {
                ".git" => !anchored || top,
                "**/.git" => true,
                "**/.git/**" => is_dir,
                ".git/**" => is_dir && top,
                _ => false,
            }
        })
    })
}

#[cfg(test)]
#[path = "workspace_contained_search_widening_hidden_tests.rs"]
mod tests;
