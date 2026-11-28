//! Whether a plain `cd` into a verified directory can fail.
//!
//! `cd <dir> && <reads>; <tail>` runs `<tail>` in `<dir>` when the `cd`
//! succeeded and in the original directory when it failed, so the read
//! sequences prove the tail in both. A `cd` into a directory that exists and
//! that the shell may search does not fail: the directory proof already
//! resolved its canonical spelling, and resolving `<dir>/.` asks the kernel
//! for the one remaining permission `cd` needs, search permission on the
//! directory itself. When that holds, the original directory is not a place
//! the tail can run, and a read there needs no proof.

use std::path::Path;

/// Whether a `cd` into `directory`, a target the directory proof verified,
/// succeeds. Only POSIX hosts answer: elsewhere every failed-`cd` branch
/// keeps its proof.
pub(in crate::pretool) fn enterable_directory(directory: &str) -> bool {
    cfg!(unix)
        && std::fs::metadata(Path::new(directory).join("."))
            .is_ok_and(|metadata| metadata.is_dir())
}

#[cfg(all(test, unix))]
mod tests {
    use super::enterable_directory;
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;

    /// The shell's own `cd` is the oracle.
    fn shell_enters(directory: &Path) -> bool {
        std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg(r#"cd "$1""#)
            .arg("sh")
            .arg(directory)
            .stderr(std::process::Stdio::null())
            .status()
            .unwrap()
            .success()
    }

    #[test]
    fn a_directory_is_entered_exactly_when_the_shell_can_enter_it() {
        let root = std::env::temp_dir().join(format!(
            "guard-entered-directory-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let open = root.join("open");
        let closed = root.join("closed");
        std::fs::create_dir_all(&open).unwrap();
        std::fs::create_dir_all(&closed).unwrap();
        std::fs::write(root.join("file.txt"), "x").unwrap();
        std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(enterable_directory(open.to_str().unwrap()));
        assert!(!enterable_directory(root.join("file.txt").to_str().unwrap()));
        assert!(!enterable_directory(root.join("missing").to_str().unwrap()));
        for directory in [
            open.clone(),
            closed.clone(),
            root.join("file.txt"),
            root.join("missing"),
        ] {
            assert_eq!(
                enterable_directory(directory.to_str().unwrap()),
                shell_enters(&directory),
                "{}",
                directory.display()
            );
        }
        std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::remove_dir_all(&root).unwrap();
    }
}
