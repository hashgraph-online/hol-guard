//! Who else can rewrite a program the box is about to run.

use std::os::unix::fs::MetadataExt;
use std::path::Path;

/// Links are followed, so this judges the real file. A file inside the
/// workspace is exempt: the agent can already write there. Group write is
/// accepted for root's group and the caller's own: a umask of 002 builds
/// interpreters so.
pub(super) fn others_can_write(path: &Path, workspace: &Path) -> bool {
    let Ok(real) = path.canonicalize() else {
        return false;
    };
    if workspace
        .canonicalize()
        .is_ok_and(|workspace| real.starts_with(workspace))
    {
        return false;
    }
    let group = nix::unistd::getgid().as_raw();
    std::fs::metadata(real).is_ok_and(|metadata| {
        metadata.is_file() && open_to_others(metadata.gid(), metadata.mode(), group)
    })
}

fn open_to_others(owner_group: u32, mode: u32, group: u32) -> bool {
    mode & 0o002 != 0 || (mode & 0o020 != 0 && owner_group != 0 && owner_group != group)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};

    #[test]
    fn world_and_foreign_group_write_are_refused() {
        assert!(open_to_others(0, 0o757, 1000));
        assert!(open_to_others(1001, 0o775, 1000));
    }

    #[test]
    fn the_common_install_layouts_stay_runnable() {
        // Own installs (Homebrew, uv, pyenv with a umask of 002, conda), and
        // ones an administrator or a distribution package installed.
        for (owner_group, mode) in [
            (1000, 0o555),
            (1000, 0o755),
            (1000, 0o775),
            (0, 0o755),
            (0, 0o775),
            (1001, 0o755),
        ] {
            assert!(!open_to_others(owner_group, mode, 1000), "{mode:o}");
        }
    }

    #[test]
    fn a_link_is_judged_by_where_the_real_file_is() {
        let base = tempfile::tempdir().unwrap();
        let [workspace, outside] = ["workspace", "outside"].map(|name| {
            let folder = base.path().join(name);
            std::fs::create_dir(&folder).unwrap();
            folder
        });
        for folder in [&workspace, &outside] {
            let real = folder.join("real");
            std::fs::write(&real, b"image").unwrap();
            std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o757)).unwrap();
        }
        let link = workspace.join("link");
        symlink(outside.join("real"), &link).unwrap();
        assert!(others_can_write(&link, &workspace));
        assert!(!others_can_write(&workspace.join("real"), &workspace));
        std::fs::set_permissions(&link, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(!others_can_write(&link, &workspace));
    }
}
