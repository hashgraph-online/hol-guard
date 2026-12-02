//! Whether a recursive `grep --include` opens anything inside `.git`.
//!
//! A content walk refuses a checkout whose `.git` it cannot clear, because
//! `grep -r` over that checkout prints `.git/config`, where a remote URL may
//! carry a token. Name-only include globs change that: `grep` then opens a
//! file only when its own name matches one of them, so
//! `grep -rn needle --include=*.py .` reads no file in `.git` unless one is
//! named like a Python source. Before this, the refusal held that search in
//! every repository root, although it never touches the metadata.
//!
//! The answer is only ever "it opens nothing there". Any entry below `.git`
//! the include selects, a walk that cannot finish within its bounds, or a
//! `.git` that is not a plain directory leaves the caller's own check in place.

use super::search_scope_filter::{Override, SearchFilter};
use std::path::{Path, PathBuf};
use std::time::Instant;

/// The most entries read below `.git`; past it the walk proves nothing.
const MAX_GIT_ENTRIES: usize = 20_000;
/// The deepest directory below `.git` the walk descends to.
const MAX_GIT_DEPTH: usize = 32;

/// True when `filter` is made of name-only include globs and no entry below
/// the directory `git` carries a name one of them selects.
pub(super) fn include_opens_nothing(
    git: &Path,
    filter: &SearchFilter,
    budget: Option<Instant>,
) -> bool {
    if filter.inclusions().is_empty() || filter.is_path_shaped() {
        return false;
    }
    if !std::fs::symlink_metadata(git).is_ok_and(|metadata| metadata.file_type().is_dir()) {
        return false;
    }
    let mut pending: Vec<(PathBuf, String, usize)> =
        vec![(git.to_path_buf(), ".git".to_owned(), 0)];
    let mut seen = 0_usize;
    while let Some((directory, relative, depth)) = pending.pop() {
        if depth > MAX_GIT_DEPTH {
            return false;
        }
        let Ok(entries) = std::fs::read_dir(&directory) else {
            return false;
        };
        for entry in entries {
            seen += 1;
            if seen > MAX_GIT_ENTRIES || budget.is_some_and(|limit| Instant::now() >= limit) {
                return false;
            }
            let Ok(entry) = entry else {
                return false;
            };
            let Ok(file_type) = entry.file_type() else {
                return false;
            };
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                return false;
            };
            let path = format!("{relative}/{name}");
            let is_directory = file_type.is_dir();
            // A directory the globs name is refused too: the walk does not
            // model whether the host then reads all of it.
            if matches!(
                filter.override_for(name, &path, is_directory),
                Override::Searched
            ) {
                return false;
            }
            if is_directory {
                pending.push((entry.path(), path, depth + 1));
            }
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::include_opens_nothing;
    use crate::pretool::search_scope_filter::SearchFilter;
    use std::path::{Path, PathBuf};

    fn checkout(label: &str) -> PathBuf {
        let root =
            std::env::temp_dir().join(format!("guard-include-git-{label}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let git = root.join(".git");
        std::fs::create_dir_all(git.join("objects/pack")).unwrap();
        std::fs::create_dir_all(git.join("refs/heads")).unwrap();
        std::fs::write(
            git.join("config"),
            "[remote \"origin\"]\n\turl = https://user:token@example.invalid/repo\n",
        )
        .unwrap();
        std::fs::write(git.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::write(git.join("refs/heads/main"), "0000\n").unwrap();
        root
    }

    fn filter(globs: &[&str]) -> SearchFilter {
        SearchFilter::from_rg_inclusions(globs).unwrap()
    }

    fn opens_nothing(root: &Path, globs: &[&str]) -> bool {
        include_opens_nothing(&root.join(".git"), &filter(globs), None)
    }

    #[test]
    fn a_source_include_opens_nothing_in_the_metadata() {
        let root = checkout("source");
        assert!(opens_nothing(&root, &["*.py"]));
        assert!(opens_nothing(&root, &["*.py", "*.md"]));
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn an_include_that_names_a_metadata_file_keeps_the_check() {
        let root = checkout("names");
        for globs in [&["config"][..], &["HEAD"], &["c*"], &["main"]] {
            assert!(!opens_nothing(&root, globs), "{globs:?}");
        }
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn a_matching_file_deep_in_the_metadata_keeps_the_check() {
        let root = checkout("hook");
        std::fs::create_dir_all(root.join(".git/hooks")).unwrap();
        std::fs::write(root.join(".git/hooks/post-commit.py"), "print(1)\n").unwrap();
        assert!(!opens_nothing(&root, &["*.py"]));
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn a_metadata_file_keeps_the_check() {
        let root =
            std::env::temp_dir().join(format!("guard-include-git-file-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join(".git"), "gitdir: /elsewhere\n").unwrap();
        assert!(!opens_nothing(&root, &["*.py"]));
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn a_source_search_of_a_checkout_is_proven_despite_its_metadata() {
        let root = checkout("proof");
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(root.join("src/app.py"), "needle = 1\n").unwrap();
        let root = std::fs::canonicalize(&root).unwrap();
        let home = root.parent().unwrap().to_str().unwrap().to_owned();
        let cwd = root.to_str().unwrap().to_owned();
        let proven = |globs: &[&str]| {
            crate::pretool::search_scope::grep_include_scope_proven(
                &["."],
                globs,
                Some(&home),
                Some(&cwd),
            )
        };
        assert!(proven(&["*.py"]));
        // The credentialed configuration is still refused when named.
        assert!(!proven(&["config"]));
        assert!(!proven(&["*.py", "c*"]));
        let _ = std::fs::remove_dir_all(root);
    }
}
