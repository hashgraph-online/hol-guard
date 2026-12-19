use std::io::Read;
use std::path::{Component, Path};

/// Scratch folder names a script or agent writes its own output into.
/// Writes to them are already proven (`plain_dot_scratch_target`).
const SCRATCH_FOLDERS: &[&str] = &[".scratch", ".temp", ".tmp"];

/// A file or folder below a scratch folder at the top of the session folder,
/// such as `.tmp/report/cohorts.jsonl` that a report script just wrote. The
/// scratch folder must be the only hidden part, so this never opens other
/// hidden state, and the session folder must not be the home or above it,
/// where `~/.tmp` would be a home dot folder. `canonical` is already fully
/// resolved, so a scratch link out of the session folder does not qualify,
/// and the caller has already refused credential names and sensitive
/// families.
pub(in crate::pretool) fn workspace_scratch_read(
    canonical: &Path,
    home_dir: Option<&str>,
    cwd: Option<&str>,
) -> bool {
    let (Some(home), Some(root)) = (
        home_dir.and_then(|home| std::fs::canonicalize(home).ok()),
        cwd.and_then(|cwd| std::fs::canonicalize(cwd).ok()),
    ) else {
        return false;
    };
    if home.starts_with(&root) {
        return false;
    }
    // A session folder under a hidden home entry (`~/.codex/sessions`) is not
    // a workspace. Scratch below it would skip the hidden-path screen that
    // the same file keeps when it is named from the real workspace. A
    // checkout under a hidden folder, such as `~/.codex/worktrees/<id>/repo`,
    // is a workspace and keeps the scratch read.
    if root.strip_prefix(&home).is_ok_and(|below| {
        below.components().any(|component| match component {
            Component::Normal(name) => name.to_string_lossy().starts_with('.'),
            _ => false,
        })
    }) && !checkout_under_home(&root, &home)
    {
        return false;
    }
    let Ok(relative) = canonical.strip_prefix(&root) else {
        return false;
    };
    let mut names = relative.components().map(|component| match component {
        Component::Normal(name) => name.to_str(),
        _ => None,
    });
    names
        .next()
        .flatten()
        .is_some_and(|first| SCRATCH_FOLDERS.contains(&first))
        && names.all(|name| name.is_some_and(|name| !name.starts_with('.')))
}

/// Whether `root` is a checkout, or sits inside one, below the user home.
/// A worktree's `.git` is a file, so either marker counts. The walk stops at
/// the home directory and does not treat the home itself as the checkout.
fn checkout_under_home(root: &Path, home: &Path) -> bool {
    let mut current = root;
    while current.starts_with(home) && current != home {
        if checkout_marker(current) {
            return true;
        }
        let Some(parent) = current.parent() else {
            break;
        };
        current = parent;
    }
    false
}

/// A checkout marker is a `.git` directory with a regular `HEAD` file and an
/// `objects` directory, or a regular gitfile whose target is a worktree
/// gitdir that points back at this folder. A planted `HEAD`, or a gitfile
/// that names an unrelated repository, is not a checkout. A symlink is not a
/// marker: a dangling link would otherwise make a session folder look like a
/// checkout.
fn checkout_marker(directory: &Path) -> bool {
    let marker = directory.join(".git");
    let Ok(metadata) = marker.symlink_metadata() else {
        return false;
    };
    if metadata.file_type().is_symlink() {
        return false;
    }
    if metadata.is_dir() {
        return checkout_repository(&marker);
    }
    if !metadata.is_file() || metadata.len() > 1024 {
        return false;
    }
    // Open the same object the size check saw, and read no more than that
    // bound. A replacement between the two pathname lookups could otherwise
    // stall the hook or hand it a larger file.
    let Ok(file) = crate::pretool::regular_file::open_regular(&marker) else {
        return false;
    };
    let Ok(opened) = file.metadata() else {
        return false;
    };
    if !opened.is_file() || opened.len() > 1024 {
        return false;
    }
    let mut text = String::new();
    if file.take(1025).read_to_string(&mut text).is_err() || text.len() > 1024 {
        return false;
    }
    let Some(target) = text.trim().strip_prefix("gitdir:") else {
        return false;
    };
    let target = target.trim();
    if target.is_empty() {
        return false;
    }
    let target = Path::new(target);
    let resolved = if target.is_absolute() {
        target.to_path_buf()
    } else {
        directory.join(target)
    };
    // A gitfile names this folder's own worktree. A full repository
    // directory somewhere else is not this folder's checkout.
    worktree_points_back(&resolved, directory)
}

/// A repository `.git` directory holds `HEAD` and `objects`. `HEAD` alone is
/// a file anyone who can write the folder can plant.
fn checkout_repository(git_dir: &Path) -> bool {
    checkout_head(git_dir)
        && std::fs::symlink_metadata(git_dir.join("objects"))
            .is_ok_and(|metadata| metadata.is_dir())
}

/// Git writes `HEAD` into a repository directory and into a worktree's
/// gitdir. A folder without that regular file is not a checkout.
fn checkout_head(git_dir: &Path) -> bool {
    std::fs::symlink_metadata(git_dir.join("HEAD")).is_ok_and(|metadata| metadata.is_file())
}

/// A worktree gitdir names the worktree's own `.git` file. An unrelated
/// directory with a planted `HEAD` does not.
fn worktree_points_back(git_dir: &Path, worktree: &Path) -> bool {
    if !checkout_head(git_dir) {
        return false;
    }
    let Some(text) = read_marker_text(&git_dir.join("gitdir")) else {
        return false;
    };
    let pointed = Path::new(text.trim());
    if pointed.as_os_str().is_empty() {
        return false;
    }
    let resolved = if pointed.is_absolute() {
        pointed.to_path_buf()
    } else {
        git_dir.join(pointed)
    };
    let Ok(resolved) = std::fs::canonicalize(resolved) else {
        return false;
    };
    std::fs::canonicalize(worktree.join(".git")).is_ok_and(|marker| resolved == marker)
}

/// Read a small regular marker. A symlink or a larger file is not a marker.
fn read_marker_text(path: &Path) -> Option<String> {
    let metadata = std::fs::symlink_metadata(path).ok()?;
    if !metadata.is_file() || metadata.len() > 1024 {
        return None;
    }
    let file = crate::pretool::regular_file::open_regular(path).ok()?;
    let opened = file.metadata().ok()?;
    if !opened.is_file() || opened.len() > 1024 {
        return None;
    }
    let mut text = String::new();
    file.take(1025).read_to_string(&mut text).ok()?;
    (text.len() <= 1024).then_some(text)
}

/// A scratch folder, or an entry below one, in a directory the session made
/// in the private temporary directory.
///
/// Work stages its own output there — `mktemp -d` for a comparison checkout,
/// a report script writing `.tmp/rows.jsonl` beside it — and reads it back.
/// Every other file in that directory already reads, because the private
/// temporary directory is the session's own space; only the scratch folder's
/// leading dot held `ls .../.tmp` for review while `ls .../node_modules`
/// beside it continued. The folder must be named for scratch and must be the
/// path's only hidden part, so a `.ssh` or a `.env` staged in the same
/// directory keeps its screen, a part the host does not spell in UTF-8 refuses
/// the read outright, and `canonical` is already resolved, so a link
/// out of the temporary directory does not qualify.
pub(in crate::pretool) fn private_temporary_scratch_read(
    canonical: &Path,
    home_dir: Option<&str>,
) -> bool {
    if !super::private_temporary::inside_private_temporary_directory(canonical, home_dir) {
        return false;
    }
    let mut hidden = Vec::new();
    for component in canonical.components() {
        let Component::Normal(name) = component else {
            continue;
        };
        // A name the host does not spell in UTF-8 cannot be read for a leading
        // dot, so it cannot be shown to be anything but hidden state.
        let Some(name) = name.to_str() else {
            return false;
        };
        if name.starts_with('.') {
            hidden.push(name);
        }
    }
    matches!(hidden.as_slice(), [only] if SCRATCH_FOLDERS.contains(only))
}

#[cfg(test)]
mod tests {
    use super::workspace_scratch_read;

    #[test]
    fn scratch_under_a_hidden_home_folder_keeps_review() {
        let root = std::env::temp_dir().join(format!(
            "guard-scratch-home-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let home = root.join("home");
        let work = root.join("work");
        let sessions = home.join(".codex/sessions");
        let worktree = home.join(".codex/worktrees/abc/repo");
        std::fs::create_dir_all(sessions.join(".scratch")).unwrap();
        std::fs::create_dir_all(worktree.join(".scratch")).unwrap();
        std::fs::create_dir_all(work.join(".scratch")).unwrap();
        let admin = root.join("admin");
        std::fs::create_dir_all(&admin).unwrap();
        std::fs::write(admin.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::write(
            worktree.join(".git"),
            format!("gitdir: {}\n", admin.display()),
        )
        .unwrap();
        std::fs::write(
            admin.join("gitdir"),
            format!("{}\n", worktree.join(".git").display()),
        )
        .unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(sessions.join("missing-gitdir"), sessions.join(".git")).unwrap();
        let empty_marker = home.join(".codex/empty-marker");
        std::fs::create_dir_all(empty_marker.join(".scratch")).unwrap();
        std::fs::write(empty_marker.join(".git"), "gitdir:\n").unwrap();
        std::fs::write(empty_marker.join(".scratch/report.txt"), "x").unwrap();
        std::fs::write(sessions.join(".scratch/report.txt"), "x").unwrap();
        std::fs::write(worktree.join(".scratch/report.txt"), "x").unwrap();
        std::fs::write(work.join(".scratch/report.txt"), "x").unwrap();
        let home = std::fs::canonicalize(&home).unwrap();
        let sessions = std::fs::canonicalize(&sessions).unwrap();
        let worktree = std::fs::canonicalize(&worktree).unwrap();
        let work = std::fs::canonicalize(&work).unwrap();
        let hidden = std::fs::canonicalize(sessions.join(".scratch/report.txt")).unwrap();
        let checked_out = std::fs::canonicalize(worktree.join(".scratch/report.txt")).unwrap();
        let plain = std::fs::canonicalize(work.join(".scratch/report.txt")).unwrap();
        let home_text = home.to_str().unwrap();
        assert!(!workspace_scratch_read(
            &hidden,
            Some(home_text),
            Some(sessions.to_str().unwrap()),
        ));
        let empty_marker = std::fs::canonicalize(home.join(".codex/empty-marker")).unwrap();
        let empty_scratch =
            std::fs::canonicalize(empty_marker.join(".scratch/report.txt")).unwrap();
        assert!(!workspace_scratch_read(
            &empty_scratch,
            Some(home_text),
            Some(empty_marker.to_str().unwrap()),
        ));
        assert!(workspace_scratch_read(
            &checked_out,
            Some(home_text),
            Some(worktree.to_str().unwrap()),
        ));
        assert!(workspace_scratch_read(
            &plain,
            Some(home_text),
            Some(work.to_str().unwrap()),
        ));
        let planted = home.join(".codex/planted");
        std::fs::create_dir_all(planted.join(".git")).unwrap();
        std::fs::create_dir_all(planted.join(".scratch")).unwrap();
        std::fs::write(planted.join(".scratch/report.txt"), "x").unwrap();
        let planted_scratch = std::fs::canonicalize(planted.join(".scratch/report.txt")).unwrap();
        let planted = std::fs::canonicalize(&planted).unwrap();
        assert!(!workspace_scratch_read(
            &planted_scratch,
            Some(home_text),
            Some(planted.to_str().unwrap()),
        ));
        let pointed = home.join(".codex/pointed");
        let unrelated = root.join("unrelated");
        std::fs::create_dir_all(pointed.join(".scratch")).unwrap();
        std::fs::create_dir_all(&unrelated).unwrap();
        std::fs::write(pointed.join(".scratch/report.txt"), "x").unwrap();
        std::fs::write(
            pointed.join(".git"),
            format!("gitdir: {}\n", unrelated.display()),
        )
        .unwrap();
        let pointed_scratch = std::fs::canonicalize(pointed.join(".scratch/report.txt")).unwrap();
        let pointed = std::fs::canonicalize(&pointed).unwrap();
        assert!(!workspace_scratch_read(
            &pointed_scratch,
            Some(home_text),
            Some(pointed.to_str().unwrap()),
        ));
        std::fs::write(unrelated.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        assert!(!workspace_scratch_read(
            &pointed_scratch,
            Some(home_text),
            Some(pointed.to_str().unwrap()),
        ));
        std::fs::create_dir_all(unrelated.join("objects")).unwrap();
        assert!(!workspace_scratch_read(
            &pointed_scratch,
            Some(home_text),
            Some(pointed.to_str().unwrap()),
        ));
        let repository = home.join(".codex/repository");
        std::fs::create_dir_all(repository.join(".git/objects")).unwrap();
        std::fs::write(repository.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::create_dir_all(repository.join(".scratch")).unwrap();
        std::fs::write(repository.join(".scratch/report.txt"), "x").unwrap();
        let repository_scratch =
            std::fs::canonicalize(repository.join(".scratch/report.txt")).unwrap();
        let repository = std::fs::canonicalize(&repository).unwrap();
        assert!(workspace_scratch_read(
            &repository_scratch,
            Some(home_text),
            Some(repository.to_str().unwrap()),
        ));
        let _ = std::fs::remove_dir_all(&root);
    }
}
