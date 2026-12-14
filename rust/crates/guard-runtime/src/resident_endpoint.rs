//! Native Unix listener ownership, independent of a reusable endpoint name.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct UnixEndpointIdentity {
    pub(crate) device: u64,
    pub(crate) inode: u64,
    pub(crate) owner: u32,
}

#[cfg(unix)]
impl UnixEndpointIdentity {
    pub(crate) fn capture(path: &std::path::Path) -> Result<Self, String> {
        use std::os::unix::fs::{FileTypeExt, MetadataExt};
        let metadata = std::fs::symlink_metadata(path)
            .map_err(|_| "native_socket_identity_unavailable".to_owned())?;
        if !metadata.file_type().is_socket() {
            return Err("native_socket_identity_invalid".to_owned());
        }
        Ok(Self {
            device: metadata.dev(),
            inode: metadata.ino(),
            owner: metadata.uid(),
        })
    }

    fn remove_if_same(&self, path: &std::path::Path) -> bool {
        if Self::capture(path).as_ref() != Ok(self) {
            return false;
        }
        std::fs::remove_file(path).is_ok()
    }
}

#[cfg(unix)]
pub(crate) struct OwnedUnixEndpoint<'a> {
    // Native replacement acquires the same home owner lock. Keep it held
    // across identity verification and unlink during endpoint teardown.
    _owner_lock: &'a crate::managed_resident::ManagedOwnerLock,
    path: std::path::PathBuf,
    pub(crate) identity: UnixEndpointIdentity,
}

#[cfg(unix)]
impl<'a> OwnedUnixEndpoint<'a> {
    pub(crate) fn capture(
        path: &std::path::Path,
        owner_lock: &'a crate::managed_resident::ManagedOwnerLock,
    ) -> Result<Self, String> {
        Ok(Self {
            _owner_lock: owner_lock,
            path: path.to_owned(),
            identity: UnixEndpointIdentity::capture(path)?,
        })
    }
}

#[cfg(unix)]
impl Drop for OwnedUnixEndpoint<'_> {
    fn drop(&mut self) {
        if self.identity.remove_if_same(&self.path) {
            if let Some(parent) = self.path.parent() {
                remove_empty_socket_directory(parent);
            }
        }
    }
}

/// Removes a resident socket directory (`<tmp>/hgr-*`) once its last socket
/// is gone, so every Guard home that ever ran a resident does not leave an
/// empty folder behind in tmp. `remove_dir` refuses a directory that still
/// holds anything, and only a real `hgr-*` directory this user owns is
/// touched. Callers hold the home's owner lock, which a replacement resident
/// for the same directory must take first.
#[cfg(unix)]
pub(crate) fn remove_empty_socket_directory(directory: &std::path::Path) {
    use std::os::unix::fs::MetadataExt;

    let named = directory
        .file_name()
        .is_some_and(|name| name.to_string_lossy().starts_with("hgr-"));
    let Ok(metadata) = std::fs::symlink_metadata(directory) else {
        return;
    };
    if named && metadata.is_dir() && metadata.uid() == nix::unistd::getuid().as_raw() {
        let _ = std::fs::remove_dir(directory);
    }
}

/// After a serving child has exited, removes the socket its generation
/// bound when a kill left it behind, then the socket directory if that is
/// now empty. The generation is part of the socket's name, so a later
/// resident's socket is never this one.
#[cfg(unix)]
pub(crate) fn remove_exited_endpoint(scope: &std::path::Path, digest: &str, generation: u64) {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};

    let Some(prefix) = digest.get(..8) else {
        return;
    };
    let directory = crate::resident_state::socket_directory_path(scope, digest);
    let socket = directory.join(format!("h3-{prefix}-{generation:016x}.sock"));
    if std::fs::symlink_metadata(&socket).is_ok_and(|metadata| {
        metadata.file_type().is_socket() && metadata.uid() == nix::unistd::getuid().as_raw()
    }) {
        let _ = std::fs::remove_file(&socket);
    }
    remove_empty_socket_directory(&directory);
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::managed_resident::acquire_managed_owner_lock;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;
    use std::path::PathBuf;

    fn fixture() -> PathBuf {
        let mut nonce = [0u8; 8];
        getrandom::fill(&mut nonce).unwrap();
        let path = std::env::temp_dir().join(format!("ep-{}", hex::encode(nonce)));
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        path
    }

    #[test]
    fn dropping_owned_endpoint_preserves_replacement_socket() {
        let directory = fixture();
        let path = directory.join("s");
        let original = UnixListener::bind(&path).unwrap();
        let owner_lock = acquire_managed_owner_lock(&directory).unwrap();
        let ownership = OwnedUnixEndpoint::capture(&path, &owner_lock).unwrap();
        fs::rename(&path, directory.join("original")).unwrap();
        let replacement = UnixListener::bind(&path).unwrap();
        let identity = UnixEndpointIdentity::capture(&path).unwrap();
        drop(ownership);
        std::thread::scope(|threads| {
            threads
                .spawn(|| {
                    assert!(matches!(acquire_managed_owner_lock(&directory),
                    Err(error) if error == "native_resident_owner_busy"));
                })
                .join()
                .unwrap();
        });
        assert_eq!(UnixEndpointIdentity::capture(&path).unwrap(), identity);
        drop(replacement);
        drop(original);
        drop(owner_lock);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn dropping_owned_endpoint_removes_only_its_socket() {
        let directory = fixture();
        let path = directory.join("s");
        let listener = UnixListener::bind(&path).unwrap();
        let owner_lock = acquire_managed_owner_lock(&directory).unwrap();
        let ownership = OwnedUnixEndpoint::capture(&path, &owner_lock).unwrap();
        drop(listener);
        drop(ownership);
        std::thread::scope(|threads| {
            threads
                .spawn(|| {
                    assert!(matches!(acquire_managed_owner_lock(&directory),
                    Err(error) if error == "native_resident_owner_busy"));
                })
                .join()
                .unwrap();
        });
        assert!(!path.exists());
        drop(owner_lock);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn cleanup_does_not_follow_a_replacement_symlink() {
        let directory = fixture();
        let path = directory.join("s");
        let listener = UnixListener::bind(&path).unwrap();
        let owner_lock = acquire_managed_owner_lock(&directory).unwrap();
        let ownership = OwnedUnixEndpoint::capture(&path, &owner_lock).unwrap();
        fs::rename(&path, directory.join("original")).unwrap();
        std::os::unix::fs::symlink(directory.join("original"), &path).unwrap();
        drop(ownership);
        std::thread::scope(|threads| {
            threads
                .spawn(|| {
                    assert!(matches!(acquire_managed_owner_lock(&directory),
                    Err(error) if error == "native_resident_owner_busy"));
                })
                .join()
                .unwrap();
        });
        assert!(fs::symlink_metadata(&path)
            .unwrap()
            .file_type()
            .is_symlink());
        assert!(UnixEndpointIdentity::capture(&directory.join("original")).is_ok());
        drop(listener);
        drop(owner_lock);
        fs::remove_dir_all(directory).unwrap();
    }

    fn socket_directory_fixture() -> (PathBuf, PathBuf) {
        let parent = fixture();
        let directory = parent.join("hgr-test");
        fs::create_dir(&directory).unwrap();
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
        (parent, directory)
    }

    #[test]
    fn dropping_the_last_endpoint_removes_its_socket_directory() {
        let (parent, directory) = socket_directory_fixture();
        let path = directory.join("s");
        let listener = UnixListener::bind(&path).unwrap();
        let owner_lock = acquire_managed_owner_lock(&parent).unwrap();
        let ownership = OwnedUnixEndpoint::capture(&path, &owner_lock).unwrap();
        drop(listener);
        drop(ownership);
        assert!(!directory.exists());
        drop(owner_lock);
        fs::remove_dir_all(parent).unwrap();
    }

    #[test]
    fn a_socket_directory_that_still_holds_a_socket_stays() {
        let (parent, directory) = socket_directory_fixture();
        let path = directory.join("s");
        let other = UnixListener::bind(directory.join("other")).unwrap();
        let listener = UnixListener::bind(&path).unwrap();
        let owner_lock = acquire_managed_owner_lock(&parent).unwrap();
        let ownership = OwnedUnixEndpoint::capture(&path, &owner_lock).unwrap();
        drop(listener);
        drop(ownership);
        assert!(!path.exists());
        assert!(directory.join("other").exists());
        drop(other);
        drop(owner_lock);
        fs::remove_dir_all(parent).unwrap();
    }

    #[test]
    fn only_hgr_socket_directories_are_removed() {
        let directory = fixture();
        remove_empty_socket_directory(&directory);
        assert!(directory.is_dir());
        fs::remove_dir_all(directory).unwrap();
    }

    fn exited_child_fixture() -> (PathBuf, String, PathBuf) {
        let scope = fixture();
        let digest = "ab".repeat(32);
        let directory = crate::resident_state::socket_directory_path(&scope, &digest);
        fs::create_dir(&directory).unwrap();
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
        (scope, digest, directory)
    }

    #[test]
    fn a_killed_childs_socket_and_directory_are_removed_after_it_exits() {
        let (scope, digest, directory) = exited_child_fixture();
        // A killed child never unlinks: the socket outlives its listener.
        drop(UnixListener::bind(directory.join("h3-abababab-0000000000000007.sock")).unwrap());
        remove_exited_endpoint(&scope, &digest, 7);
        assert!(!directory.exists());
        fs::remove_dir_all(scope).unwrap();
    }

    #[test]
    fn a_later_generations_socket_keeps_the_directory() {
        let (scope, digest, directory) = exited_child_fixture();
        let later = directory.join("h3-abababab-0000000000000008.sock");
        let listener = UnixListener::bind(&later).unwrap();
        remove_exited_endpoint(&scope, &digest, 7);
        assert!(later.exists());
        drop(listener);
        fs::remove_dir_all(directory).unwrap();
        fs::remove_dir_all(scope).unwrap();
    }
}
