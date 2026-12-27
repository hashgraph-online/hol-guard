//! Create private directories, and undo them by identity when a binding fails.

use std::fs::File;
use std::io;
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};

use winapi::shared::minwindef::{DWORD, FALSE};
use winapi::shared::ntdef::HANDLE;
use winapi::um::fileapi::CreateDirectoryW;
use winapi::um::minwinbase::SECURITY_ATTRIBUTES;
use windows_permissions::SecurityDescriptor;

use super::super::file_identity::file_information;
use super::super::private_files::{
    mark_handle_for_delete, open_raw_directory_bound, validate_handle,
};

const ERROR_ALREADY_EXISTS: i32 = 183;

/// Create one owner-private directory with its security descriptor applied at
/// creation time. Returns whether this call created the directory.
pub fn create_private_directory(
    path: &Path,
    security_descriptor: &SecurityDescriptor,
) -> io::Result<bool> {
    match create_private_directory_handle(path, security_descriptor) {
        Ok((_directory, created)) => Ok(created),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Ok(false),
        Err(error) => Err(error),
    }
}

pub(super) fn create_private_directory_handle(
    path: &Path,
    security_descriptor: &SecurityDescriptor,
) -> io::Result<(File, bool)> {
    let path_w = super::super::wide_path(path)?;
    let mut security = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as DWORD,
        lpSecurityDescriptor: security_descriptor as *const _ as *mut _,
        bInheritHandle: FALSE,
    };
    // SAFETY: The path is NUL-terminated; SECURITY_ATTRIBUTES and its
    // descriptor remain valid through the synchronous CreateDirectoryW call.
    if unsafe { CreateDirectoryW(path_w.as_ptr(), &mut security) } != FALSE {
        // The barrier must not hold DELETE: it withholds delete sharing, so
        // everyone else binding this new directory would be refused for as
        // long as its creator stays bound.
        // A failed reopen has no verified handle to bind cleanup to. Retain
        // the owner-private directory for recovery; never issue a path-based
        // delete after creation, even while the parent binding is held.
        let directory = open_raw_directory_bound(path, true, true, false)?;
        if let Err(error) = validate_handle(&directory, true) {
            // Once the handle exists, cleanup is handle-bound and cannot be
            // redirected by a pathname replacement.
            let _ = remove_created_directory(path, directory);
            return Err(error);
        }
        return Ok((directory, true));
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error() == Some(ERROR_ALREADY_EXISTS) {
        return Err(io::Error::new(io::ErrorKind::AlreadyExists, error));
    }
    Err(error)
}

/// Delete only directories created by this binding, in reverse ancestry order.
/// `created` names each one with its position in `handles`. Cleanup is
/// deliberately best effort: the operation that failed remains the
/// authoritative error, while pre-existing directories are never touched.
pub(super) fn cleanup_created_components(
    mut handles: Vec<File>,
    created: &[(usize, PathBuf)],
    current: Option<(&Path, File)>,
) {
    if let Some((path, barrier)) = current {
        let _ = remove_created_directory(path, barrier);
    }
    for (index, path) in created.iter().rev() {
        handles.truncate(index + 1);
        if let Some(barrier) = handles.pop() {
            let _ = remove_created_directory(path, barrier);
        }
    }
}

/// Delete the directory `barrier` holds open at `path`, if it is still there.
///
/// A barrier withholds delete sharing, so it has to close before a handle with
/// DELETE can open. Comparing both identities keeps a directory that took the
/// name in between, and an open refused because someone else has bound the
/// directory leaves it to them.
pub(super) fn remove_created_directory(path: &Path, barrier: File) -> io::Result<()> {
    let created = file_information(barrier.as_raw_handle() as HANDLE)?;
    drop(barrier);
    let directory = open_raw_directory_bound(path, false, false, true)?;
    validate_handle(&directory, true)?;
    if file_information(directory.as_raw_handle() as HANDLE)? != created {
        return Ok(());
    }
    mark_handle_for_delete(&directory)
}

#[cfg(test)]
#[path = "directory_shared_tests.rs"]
mod tests;
