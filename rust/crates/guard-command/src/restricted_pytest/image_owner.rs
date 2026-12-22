//! Who else can rewrite a program the box is about to run.

use std::os::unix::fs::MetadataExt;
use std::path::Path;

/// Links are followed, so this judges the real file. Group write is accepted
/// for root's group and the caller's own: a umask of 002 builds interpreters so.
pub(super) fn others_can_write(path: &Path) -> bool {
    let (user, group) = (
        nix::unistd::getuid().as_raw(),
        nix::unistd::getgid().as_raw(),
    );
    std::fs::metadata(path).is_ok_and(|metadata| {
        metadata.is_file() && foreign(metadata.uid(), metadata.gid(), metadata.mode(), user, group)
    })
}

fn foreign(owner: u32, owner_group: u32, mode: u32, user: u32, group: u32) -> bool {
    (owner != 0 && owner != user)
        || mode & 0o002 != 0
        || (mode & 0o020 != 0 && owner_group != 0 && owner_group != group)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};

    #[test]
    fn only_root_and_the_caller_may_be_able_to_write_an_image() {
        assert!(!foreign(0, 0, 0o755, 1000, 1000));
        assert!(!foreign(1000, 1000, 0o775, 1000, 1000));
        assert!(foreign(1001, 1001, 0o755, 1000, 1000));
        assert!(foreign(1000, 1001, 0o775, 1000, 1000));
        assert!(foreign(0, 0, 0o757, 1000, 1000));
    }

    #[test]
    fn the_common_install_layouts_stay_runnable() {
        // Homebrew, uv, pyenv and conda install as the caller; a shared
        // conda or a distribution package installs as root.
        for (owner, group, mode) in [
            (1000, 1000, 0o555),
            (1000, 1000, 0o755),
            (1000, 1000, 0o775),
            (0, 0, 0o755),
            (0, 50, 0o755),
        ] {
            assert!(!foreign(owner, group, mode, 1000, 1000), "{owner} {mode:o}");
        }
    }

    #[test]
    fn a_link_is_judged_by_the_file_it_reaches() {
        let base = tempfile::tempdir().unwrap();
        let (real, link) = (base.path().join("real"), base.path().join("link"));
        std::fs::write(&real, b"image").unwrap();
        symlink(&real, &link).unwrap();
        for (mode, refused) in [(0o755, false), (0o757, true)] {
            std::fs::set_permissions(&real, std::fs::Permissions::from_mode(mode)).unwrap();
            assert_eq!(others_can_write(&link), refused, "{mode:o}");
        }
    }
}
