//! Go's build cache inside the workspace.
//!
//! When `$HOME` is not writable, as in a harness sandbox, agents point
//! `GOCACHE` at a folder in the project (`.gocache`), and Go fills it with
//! build output. The agent then removes it before handing back the work.
//! Git sees that folder as untracked work, so the removal would be held even
//! though everything in it is what `go build` and `go test` write again.
//!
//! The cache has a layout Go alone creates: a fixed `README` at its root,
//! `trim.txt` (and `testexpire.txt` after `go clean -testcache`), and
//! two-hex-digit folders that hold only `<64 hex digits>-a` and `-d` entries.
//! A folder counts as a Go build cache only when every entry matches that
//! layout. Anything else, such as a link, a nested folder, a stray note or
//! the fuzz cache, keeps the review. The walk reads only metadata and the
//! `README`, and gives up within a budget shared by the whole command.
use std::path::{Component, Path, PathBuf};
use std::time::Instant;

/// The `README` Go writes at the root of every build cache.
pub(super) const GO_CACHE_README: &str =
    "This directory holds cached build artifacts from the Go build system.\n\
Run \"go clean -cache\" if the directory is getting too large.\n\
Run \"go clean -fuzzcache\" to delete the fuzz cache.\n\
See golang.org to learn more about Go.\n";

/// The same `README` as newer Go toolchains write it, pointing at go.dev.
const GO_CACHE_README_GO_DEV: &str =
    "This directory holds cached build artifacts from the Go build system.\n\
Run \"go clean -cache\" if the directory is getting too large.\n\
Run \"go clean -fuzzcache\" to delete the fuzz cache.\n\
See go.dev to learn more about Go.\n";

/// The most entries the checks for one command read before they give up.
const ENTRY_BUDGET: usize = 200_000;

/// The longest the checks for one command walk caches, within what is left
/// of the submission's own deadline.
const WALK_BUDGET: std::time::Duration = std::time::Duration::from_millis(200);

/// The Go build caches found while judging one command. Every check shares
/// one entry budget and one deadline, capped by the submission's, and a
/// folder is walked at most once, so several operands inside one cache cost
/// one walk. Running out of either budget keeps the review.
#[derive(Default)]
pub(super) struct GoCaches {
    walked: Vec<(PathBuf, bool)>,
    budget: Option<(usize, Instant)>,
}

impl GoCaches {
    /// Whether `operand`, relative to `cwd`, is or sits beneath a Go build
    /// cache. Every component must be a plain name: a `..` anywhere, an
    /// absolute path, or a `.git` entry keeps the review, so a destination
    /// such as `.gocache/../notes` is never judged by the cache it passes
    /// through.
    pub(super) fn contain(&mut self, cwd: &Path, operand: &str) -> bool {
        let mut names = Vec::new();
        for component in Path::new(operand).components() {
            match component {
                Component::CurDir => {}
                Component::Normal(name) if name != ".git" => names.push(name),
                _ => return false,
            }
        }
        let mut directory = cwd.to_path_buf();
        for name in names {
            directory.push(name);
            let Ok(metadata) = std::fs::symlink_metadata(&directory) else {
                return false;
            };
            if !metadata.is_dir() || std::fs::symlink_metadata(directory.join(".git")).is_ok() {
                return false;
            }
            if self.is_go_build_cache(&directory) {
                return true;
            }
        }
        false
    }

    fn is_go_build_cache(&mut self, directory: &Path) -> bool {
        if let Some((_, answer)) = self.walked.iter().find(|(path, _)| path == directory) {
            return *answer;
        }
        let (remaining, stop) = self.budget.get_or_insert_with(|| {
            let own = Instant::now() + WALK_BUDGET;
            let stop = crate::pretool::search_scope_budget::submission_walk_stop()
                .map_or(own, |submission| submission.min(own));
            (ENTRY_BUDGET, stop)
        });
        let mut walk = Walk {
            remaining,
            stop: *stop,
        };
        let answer = walk.go_build_cache(directory);
        self.walked.push((directory.to_path_buf(), answer));
        answer
    }
}

/// One walk's share of the command's entry budget and deadline.
struct Walk<'a> {
    remaining: &'a mut usize,
    stop: Instant,
}

impl Walk<'_> {
    /// Counts one entry; false once either budget runs out.
    fn step(&mut self) -> bool {
        match self.remaining.checked_sub(1) {
            Some(left) if Instant::now() < self.stop => {
                *self.remaining = left;
                true
            }
            _ => false,
        }
    }

    /// Whether every entry under `directory` follows the layout Go writes.
    fn go_build_cache(&mut self, directory: &Path) -> bool {
        let mut readme = false;
        let Ok(entries) = std::fs::read_dir(directory) else {
            return false;
        };
        for entry in entries {
            let Ok(entry) = entry else {
                return false;
            };
            if !self.step() {
                return false;
            }
            let Ok(kind) = entry.file_type() else {
                return false;
            };
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                return false;
            };
            let fits = match name {
                "README" if kind.is_file() => {
                    readme = holds_go_readme(&entry.path());
                    readme
                }
                "trim.txt" | "testexpire.txt" => kind.is_file(),
                _ if kind.is_dir() && is_hex(name, 2) => {
                    self.holds_only_cache_entries(&entry.path())
                }
                _ => false,
            };
            if !fits {
                return false;
            }
        }
        readme
    }

    /// Whether a two-hex-digit folder holds only regular `<hash>-a` /
    /// `<hash>-d` files.
    fn holds_only_cache_entries(&mut self, folder: &Path) -> bool {
        let Ok(entries) = std::fs::read_dir(folder) else {
            return false;
        };
        for entry in entries {
            let Ok(entry) = entry else {
                return false;
            };
            if !self.step() || !entry.file_type().is_ok_and(|kind| kind.is_file()) {
                return false;
            }
            let name = entry.file_name();
            let fits = name.to_str().is_some_and(|name| {
                name.strip_suffix("-a")
                    .or_else(|| name.strip_suffix("-d"))
                    .is_some_and(|hash| is_hex(hash, 64))
            });
            if !fits {
                return false;
            }
        }
        true
    }
}

fn holds_go_readme(file: &Path) -> bool {
    std::fs::symlink_metadata(file).is_ok_and(|metadata| metadata.len() <= 4096)
        && std::fs::read_to_string(file)
            .is_ok_and(|text| text == GO_CACHE_README || text == GO_CACHE_README_GO_DEV)
}

fn is_hex(text: &str, length: usize) -> bool {
    text.len() == length
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

#[cfg(test)]
#[path = "workspace_contained_go_cache_tests.rs"]
mod tests;
