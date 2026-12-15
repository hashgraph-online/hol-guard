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
//! `README`, and gives up within a fixed budget.
use std::path::Path;

/// The `README` Go writes at the root of every build cache.
pub(super) const GO_CACHE_README: &str =
    "This directory holds cached build artifacts from the Go build system.\n\
Run \"go clean -cache\" if the directory is getting too large.\n\
Run \"go clean -fuzzcache\" to delete the fuzz cache.\n\
See golang.org to learn more about Go.\n";

/// The most entries one check reads before it gives up.
const ENTRY_BUDGET: usize = 200_000;

/// Whether `operand`, relative to `cwd`, is or sits beneath a Go build cache,
/// with no `.git` entry on the way.
pub(super) fn inside_a_go_build_cache(cwd: &Path, operand: &str) -> bool {
    let relative = Path::new(operand);
    if relative.is_absolute() {
        return false;
    }
    let mut directory = cwd.to_path_buf();
    for component in relative.components() {
        let name = match component {
            std::path::Component::CurDir => continue,
            std::path::Component::Normal(name) => name,
            _ => return false,
        };
        if name == ".git" {
            return false;
        }
        directory.push(name);
        let Ok(metadata) = std::fs::symlink_metadata(&directory) else {
            return false;
        };
        if !metadata.is_dir() || std::fs::symlink_metadata(directory.join(".git")).is_ok() {
            return false;
        }
        if is_go_build_cache(&directory) {
            return true;
        }
    }
    false
}

/// Whether every entry under `directory` follows the layout Go writes.
fn is_go_build_cache(directory: &Path) -> bool {
    let started = std::time::Instant::now();
    let mut remaining = ENTRY_BUDGET;
    let mut readme = false;
    let Ok(entries) = std::fs::read_dir(directory) else {
        return false;
    };
    for entry in entries {
        let Ok(entry) = entry else {
            return false;
        };
        remaining = match remaining.checked_sub(1) {
            Some(left) if started.elapsed() < std::time::Duration::from_millis(200) => left,
            _ => return false,
        };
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
                holds_only_cache_entries(&entry.path(), &mut remaining, started)
            }
            _ => false,
        };
        if !fits {
            return false;
        }
    }
    readme
}

fn holds_go_readme(file: &Path) -> bool {
    std::fs::symlink_metadata(file).is_ok_and(|metadata| metadata.len() <= 4096)
        && std::fs::read_to_string(file).is_ok_and(|text| text == GO_CACHE_README)
}

/// Whether a two-hex-digit folder holds only regular `<hash>-a` / `<hash>-d`
/// files.
fn holds_only_cache_entries(
    folder: &Path,
    remaining: &mut usize,
    started: std::time::Instant,
) -> bool {
    let Ok(entries) = std::fs::read_dir(folder) else {
        return false;
    };
    for entry in entries {
        let Ok(entry) = entry else {
            return false;
        };
        *remaining = match remaining.checked_sub(1) {
            Some(left) if started.elapsed() < std::time::Duration::from_millis(200) => left,
            _ => return false,
        };
        if !entry.file_type().is_ok_and(|kind| kind.is_file()) {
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

fn is_hex(text: &str, length: usize) -> bool {
    text.len() == length
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

#[cfg(test)]
#[path = "workspace_contained_go_cache_tests.rs"]
mod tests;
