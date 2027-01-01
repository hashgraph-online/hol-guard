//! Whether the route from an entered folder to a file operand stays in
//! folders only the home folder's owner can change.

use std::path::{Component, Path};

/// Whether a name that does not resolve yet still passes through a hidden
/// entry, a link, or a directory someone else can change.
pub(super) fn unresolved_operand_leaves_owner_chain(
    base: &Path,
    joined: &Path,
    home: &Path,
) -> bool {
    let Ok(relative) = joined.strip_prefix(base) else {
        return true;
    };
    if relative.components().any(|component| {
        !matches!(component, Component::Normal(name) if !name.to_string_lossy().starts_with('.'))
    }) {
        return true;
    }
    let mut current = base.to_path_buf();
    let mut deepest = base.to_path_buf();
    for component in relative.components() {
        let Component::Normal(name) = component else {
            return true;
        };
        current.push(name);
        match std::fs::symlink_metadata(&current) {
            Ok(metadata) if metadata.file_type().is_symlink() => return true,
            Ok(_) => deepest = current.clone(),
            Err(_) => break,
        }
    }
    !descendant_directories_owner_only(base, &deepest, home)
}

/// Whether the spelling of an operand, including each link it follows, passes
/// through a folder someone other than the home owner can change, or leaves
/// the entered folder.
pub(super) fn spelled_route_leaves_owner_chain(base: &Path, joined: &Path, home: &Path) -> bool {
    let mut pending = vec![joined.to_path_buf()];
    let mut hops = 0;
    while let Some(path) = pending.pop() {
        hops += 1;
        if hops > 16 {
            return true;
        }
        let Ok(relative) = path.strip_prefix(base) else {
            return true;
        };
        let mut current = base.to_path_buf();
        if !owner_only_directory(&current, home) {
            return true;
        }
        let mut components = relative.components();
        while let Some(component) = components.next() {
            match component {
                Component::Normal(name) => current.push(name),
                // `docs/../SKILL.md` stays inside the entered folder. A `..`
                // that would leave it is the same refusal as any other escape.
                Component::ParentDir => {
                    if current == base || !current.pop() || !current.starts_with(base) {
                        return true;
                    }
                    continue;
                }
                _ => return true,
            }
            let Ok(metadata) = std::fs::symlink_metadata(&current) else {
                break;
            };
            if metadata.file_type().is_symlink() {
                let Ok(target) = std::fs::read_link(&current) else {
                    return true;
                };
                let mut next = if target.is_absolute() {
                    target
                } else {
                    current.parent().unwrap_or(base).join(target)
                };
                for rest in components {
                    match rest {
                        Component::Normal(name) => next.push(name),
                        // Keep `..` so the next walk checks the directory the
                        // shell enters before it steps back out.
                        Component::ParentDir => next.push(".."),
                        _ => return true,
                    }
                }
                pending.push(next);
                break;
            }
            if metadata.is_dir() && !owner_only_directory(&current, home) {
                return true;
            }
        }
    }
    false
}

/// Whether `folder` is a directory only the home folder's owner may change.
#[cfg(unix)]
pub(super) fn owner_only_directory(folder: &Path, home: &Path) -> bool {
    crate::pretool::search::owner_only_home_folder(folder, home)
}

/// Whether `folder` is a directory the signed-in user owns and nobody but that
/// user, the system or an administrator may change. A junction or link has its
/// own access list, which does not answer for the folder it leads to, so it is
/// refused.
#[cfg(windows)]
pub(super) fn owner_only_directory(folder: &Path, _home: &Path) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    std::fs::symlink_metadata(folder).is_ok_and(|metadata| {
        metadata.is_dir() && metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0
    }) && guard_runtime_windows_process::owned_by_current_user(folder)
        && guard_runtime_windows_process::writable_only_by_trusted(folder)
}

/// Whether every directory from the entered folder down to `canonical` is
/// one only the home folder's owner may change.
fn descendant_directories_owner_only(base: &Path, canonical: &Path, home: &Path) -> bool {
    let Ok(relative) = canonical.strip_prefix(base) else {
        return false;
    };
    let mut folder = base.to_path_buf();
    relative.components().all(|component| {
        let Component::Normal(name) = component else {
            return false;
        };
        folder.push(name);
        if !folder.is_dir() {
            return true;
        }
        owner_only_directory(&folder, home)
    })
}
