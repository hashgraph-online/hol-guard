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
use crate::pretool::search_scope_glob::{expand_braces, glob_matches};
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
                if excludes_git(&path, cwd, exclusions) {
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

/// Whether an exclusion glob keeps ripgrep out of this `.git`: a glob naming
/// it (`.git`, `**/.git`) or everything inside it (`.git/**`). A glob the
/// matcher cannot read excludes nothing.
fn excludes_git(path: &Path, cwd: &Path, exclusions: &[String]) -> bool {
    let Some(relative) = path
        .strip_prefix(cwd)
        .ok()
        .and_then(|relative| relative.to_str())
        .map(|relative| relative.replace('\\', "/"))
    else {
        return false;
    };
    let inside = format!("{relative}/\u{1}");
    exclusions.iter().any(|exclusion| {
        let glob = exclusion.trim_start_matches('/').trim_end_matches('/');
        let Ok(alternatives) = expand_braces(glob) else {
            return false;
        };
        alternatives.iter().any(|alternative| {
            let matches = |subject: &str| glob_matches(alternative, subject).unwrap_or(false);
            if alternative.contains('/') || exclusion.starts_with('/') {
                matches(&relative) || matches(&inside)
            } else {
                matches(".git")
            }
        })
    })
}

#[cfg(test)]
#[path = "workspace_contained_search_widening_hidden_tests.rs"]
mod tests;
