//! Where the administrative folders of the repositories around a search root
//! really live.

use std::io::Read;
use std::path::{Path, PathBuf};

/// Whether `root` holds, or sits inside, the administrative folder of any
/// repository around it, or the common folder that administrative folder
/// shares. A `.git` file or link may name any folder, such as `.github`, as
/// that folder, and its hooks, config and remote URLs are then reachable by a
/// path that never spells `.git`. Every enclosing repository is checked, not
/// only the nearest: an outer work tree's pointer may name a folder inside a
/// nested one. A pointer that cannot be read or resolved counts as an overlap.
pub(super) fn administrative_overlap(root: &Path) -> bool {
    root.ancestors().any(|repository| {
        let pointer = repository.join(".git");
        std::fs::symlink_metadata(&pointer).is_ok()
            && administrative_folders(repository, &pointer).is_none_or(|folders| {
                folders
                    .iter()
                    .any(|admin| root.starts_with(admin) || admin.starts_with(root))
            })
    })
}

/// Whether the `.git` file or link at `pointer`, met below `root` by a walk
/// that skips hidden entries, names an administrative folder the walk would
/// list under visible names: one around `root`, or one inside it that no
/// hidden folder hides, as a submodule's `.git/modules/<name>` is hidden. A
/// pointer that cannot be read or resolved counts as an overlap.
pub(super) fn pointer_overlaps(pointer: &Path, root: &Path) -> bool {
    let (Some(repository), Ok(root)) = (pointer.parent(), std::fs::canonicalize(root)) else {
        return true;
    };
    administrative_folders(repository, pointer).is_none_or(|folders| {
        folders.iter().any(|admin| {
            root.starts_with(admin)
                || admin.strip_prefix(&root).is_ok_and(|inside| {
                    !inside
                        .components()
                        .any(|part| part.as_os_str().to_string_lossy().starts_with('.'))
                })
        })
    })
}

/// The administrative folder a `.git` entry names, plus the common folder its
/// `commondir` file names. A link is followed first, since it may name either
/// a folder or a pointer file.
fn administrative_folders(repository: &Path, pointer: &Path) -> Option<Vec<PathBuf>> {
    let entry = std::fs::canonicalize(pointer).ok()?;
    let admin = if entry.is_dir() {
        entry
    } else {
        let content = small_text(&entry)?;
        let target = content
            .strip_suffix('\n')
            .unwrap_or(&content)
            .strip_prefix("gitdir: ")
            .filter(|target| !target.is_empty())?;
        std::fs::canonicalize(repository.join(target))
            .ok()
            .filter(|admin| admin.is_dir())?
    };
    let commondir = admin.join("commondir");
    let common = match std::fs::symlink_metadata(&commondir) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(_) => return None,
        Ok(_) => {
            let content = small_text(&commondir)?;
            let target = content.trim_end_matches(['\n', '\r']).to_owned();
            if target.is_empty() {
                return None;
            }
            Some(std::fs::canonicalize(admin.join(target)).ok()?)
        }
    };
    Some([Some(admin), common].into_iter().flatten().collect())
}

/// The text of a small regular file, refusing anything with a line break
/// inside it or a NUL byte.
fn small_text(path: &Path) -> Option<String> {
    let metadata = std::fs::metadata(path).ok()?;
    if !metadata.is_file() || metadata.len() > 1024 {
        return None;
    }
    let mut content = String::new();
    crate::pretool::regular_file::open_regular(path)
        .and_then(|file| file.take(1025).read_to_string(&mut content))
        .ok()?;
    let body = content.strip_suffix('\n').unwrap_or(&content);
    (!body.contains(['\n', '\r', '\0'])).then_some(content)
}
