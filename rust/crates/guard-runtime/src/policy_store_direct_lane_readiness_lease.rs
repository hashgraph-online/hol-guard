//! Observe an exact publication's private lock without creating anything.
#![forbid(unsafe_code)]

#[cfg(unix)]
use std::fs::File;
#[cfg(unix)]
use std::io::ErrorKind;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

#[cfg(windows)]
use guard_policy_snapshot::WindowsWorkspaceReadinessLease;
#[cfg(unix)]
use guard_policy_snapshot::WorkspaceReadinessLease;
#[cfg(unix)]
use nix::fcntl::{open, openat, OFlag};
#[cfg(unix)]
use nix::sys::stat::Mode;
#[cfg(unix)]
use nix::unistd::Uid;

use super::{PolicySnapshotStore, DIRECT_LANE_ACK_DIRECTORY};

impl PolicySnapshotStore {
    /// Observe an exact workspace without recording an admission or taking
    /// an evaluating hook's generation settle wait.
    pub(crate) fn direct_workspace_ready(
        &self,
        workspace: &str,
        generation: u64,
        policy_digest: &str,
        publication: &str,
    ) -> bool {
        let Ok((_, binding)) = self.check_direct(workspace, false, Some(Instant::now())) else {
            return false;
        };
        #[cfg(unix)]
        let lease = binding.workspace_readiness_lease.as_ref();
        #[cfg(windows)]
        let lease = binding.windows_workspace_readiness_lease.as_ref();
        let Some(lease) = lease else {
            return false;
        };
        binding.generation == generation
            && binding.policy_digest == policy_digest
            && lease.publication == publication
            && self.direct_lane.try_lock().is_ok_and(|current| {
                current
                    .as_ref()
                    .is_some_and(|current| Arc::ptr_eq(&binding, current))
                    && held(&self.state_base, lease)
            })
    }
}

#[cfg(unix)]
pub(super) fn held(state_base: &Path, lease: &WorkspaceReadinessLease) -> bool {
    let Some(file) = open_lease(state_base, lease) else {
        return false;
    };
    // Other observers may hold a shared probe. Only the owner's exclusive
    // lock can keep a shared probe from opening the readiness lease.
    fs2::FileExt::try_lock_shared(&file).is_err_and(|error| error.kind() == ErrorKind::WouldBlock)
}

#[cfg(unix)]
fn open_lease(state_base: &Path, lease: &WorkspaceReadinessLease) -> Option<File> {
    let directory_flags =
        OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;
    let base = File::from(open(state_base, directory_flags, Mode::empty()).ok()?);
    let directory = File::from(
        openat(
            &base,
            DIRECT_LANE_ACK_DIRECTORY,
            directory_flags,
            Mode::empty(),
        )
        .ok()?,
    );
    let owner = Uid::effective().as_raw();
    if ![&base, &directory].into_iter().all(|directory| {
        directory
            .metadata()
            .is_ok_and(|meta| meta.is_dir() && meta.uid() == owner && meta.mode() & 0o077 == 0)
    }) {
        return None;
    }
    let name = format!(".workspace-readiness-{}.live", lease.publication);
    let flags = OFlag::O_RDWR | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC | OFlag::O_NONBLOCK;
    let file = File::from(openat(&directory, name.as_str(), flags, Mode::empty()).ok()?);
    file.metadata()
        .is_ok_and(|meta| {
            meta.is_file()
                && meta.uid() == owner
                && meta.mode() & 0o077 == 0
                && meta.nlink() == 1
                && (meta.dev(), meta.ino()) == (lease.device, lease.inode)
        })
        .then_some(file)
}

#[cfg(windows)]
fn held(state_base: &Path, lease: &WindowsWorkspaceReadinessLease) -> bool {
    use crate::resident_state::verify_windows_private_file;
    use guard_runtime_windows_process::{
        bind_readonly_directory, exact_handle_file_id, is_single_link_handle,
    };
    use std::ffi::OsStr;

    const ERROR_LOCK_VIOLATION: i32 = 33;
    let check = || {
        let base = bind_readonly_directory(state_base).ok()?;
        verify_windows_private_file(base.handle()).ok()?;
        let directory =
            bind_readonly_directory(&base.path().join(DIRECT_LANE_ACK_DIRECTORY)).ok()?;
        verify_windows_private_file(directory.handle()).ok()?;
        let name = format!(".workspace-readiness-{}.live", lease.publication);
        let file = directory.open_private_file(OsStr::new(&name)).ok()?;
        if !is_single_link_handle(&file).ok()?
            || exact_handle_file_id(&file).ok()?.to_hex() != lease.file_id
        {
            return None;
        }
        // ERROR_LOCK_VIOLATION is evidence that the verified file is locked.
        // Sharing or ACL failures carry no such evidence.
        Some(
            fs2::FileExt::try_lock_shared(&file)
                .is_err_and(|error| error.raw_os_error() == Some(ERROR_LOCK_VIOLATION)),
        )
    };
    check().unwrap_or(false)
}

#[cfg(all(test, windows))]
mod windows_tests {
    use super::*;
    use crate::resident_state::{ensure_private_directory_under, private_file};
    use fs2::FileExt;
    use guard_runtime_windows_process::exact_handle_file_id;
    use std::fs::{self, OpenOptions};
    use std::io::{self, Write};
    use std::os::windows::fs::OpenOptionsExt;

    #[test]
    fn windows_workspace_readiness_requires_an_exact_exclusive_lock() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let base = ensure_private_directory_under(&root.join("runtime"), &root, true).unwrap();
        let directory =
            ensure_private_directory_under(&base.join(DIRECT_LANE_ACK_DIRECTORY), &root, true)
                .unwrap();
        let publication = "a".repeat(32);
        let path = directory.join(format!(".workspace-readiness-{publication}.live"));
        let file = private_file(&path, true, &root).unwrap();
        let lease = WindowsWorkspaceReadinessLease {
            publication,
            file_id: exact_handle_file_id(&file).unwrap().to_hex(),
        };
        assert!(!held(&base, &lease));
        FileExt::try_lock_shared(&file).unwrap();
        assert!(!held(&base, &lease));
        FileExt::unlock(&file).unwrap();
        FileExt::try_lock_exclusive(&file).unwrap();
        assert!(held(&base, &lease));

        let (volume, id) = lease.file_id.split_once('-').unwrap();
        let other_volume: u64 = u64::from_str_radix(volume, 16).unwrap() ^ 1;
        let wrong_volume = WindowsWorkspaceReadinessLease {
            file_id: format!("{other_volume:016x}-{id}"),
            ..lease.clone()
        };
        assert!(!held(&base, &wrong_volume));
        FileExt::unlock(&file).unwrap();
        assert!(!held(&base, &lease));
        drop(file);
        let unshareable = OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(0)
            .open(&path)
            .unwrap();
        FileExt::try_lock_exclusive(&unshareable).unwrap();
        assert!(!held(&base, &lease));
        FileExt::unlock(&unshareable).unwrap();
        drop(unshareable);

        let file = OpenOptions::new().read(true).open(&path).unwrap();
        fs::rename(&path, directory.join("retired")).unwrap();
        let replacement = private_file(&path, true, &root).unwrap();
        FileExt::try_lock_exclusive(&replacement).unwrap();
        assert!(!held(&base, &lease));
        drop(file);
        FileExt::unlock(&replacement).unwrap();
        drop(replacement);
        fs::remove_file(&path).unwrap();
        fs::create_dir(&path).unwrap();
        assert!(!held(&base, &lease));
    }

    #[test]
    fn windows_readiness_lease_command_releases_on_publisher_eof() {
        struct Observe<'a> {
            state: &'a Path,
            response: Vec<u8>,
        }

        impl Write for Observe<'_> {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                self.response.write(bytes)
            }

            fn flush(&mut self) -> io::Result<()> {
                let lease = serde_json::from_slice(&self.response).unwrap();
                assert!(held(self.state, &lease));
                Ok(())
            }
        }

        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let base =
            ensure_private_directory_under(&root.join("native-runtime"), &root, true).unwrap();
        let directory =
            ensure_private_directory_under(&base.join(DIRECT_LANE_ACK_DIRECTORY), &root, true)
                .unwrap();
        let mut output = Observe {
            state: &base,
            response: Vec::new(),
        };
        crate::windows_hook_readiness_lease::run(&root, io::empty(), &mut output).unwrap();
        let lease: WindowsWorkspaceReadinessLease =
            serde_json::from_slice(&output.response).unwrap();
        assert!(!held(&base, &lease));
        assert_eq!(fs::read_dir(directory).unwrap().count(), 0);
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::policy_store::policy_store_direct_lane::tests::{
        binding, fixture, push, write_current_ack, Fixture,
    };
    use serde_json::{json, Value};
    use std::fs::{self, OpenOptions};
    use std::os::unix::fs::OpenOptionsExt;

    fn lock_file(path: &Path) -> File {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .unwrap();
        fs2::FileExt::try_lock_exclusive(&file).unwrap();
        file
    }

    fn publication_binding(fixture: &Fixture, workspace: &str, name: &str, lease: &File) -> Value {
        let mut binding = binding(fixture, workspace);
        let identity = lease.metadata().unwrap();
        binding["workspace_readiness_lease"] = json!({
            "publication": name,
            "device": identity.dev(),
            "inode": identity.ino(),
        });
        binding
    }

    #[test]
    fn workspace_readiness_only_recognizes_the_exact_live_publication() {
        let fixture = fixture("workspace-readiness-lease");
        let workspace = fixture.root.to_str().unwrap();
        let compiled = fixture.root.join("compiled");
        let unregistered = fixture.root.join("unregistered");
        fs::create_dir(&compiled).unwrap();
        fs::create_dir(&unregistered).unwrap();
        let compiled = compiled.to_str().unwrap();
        let unregistered = unregistered.to_str().unwrap();
        let ready_for = |workspace: &str, publication: &str| {
            fixture.store.direct_workspace_ready(
                workspace,
                fixture.snapshot.generation,
                &fixture.snapshot.policy_digest,
                publication,
            )
        };
        let ready = |publication: &str| ready_for(workspace, publication);
        let directory = fixture.root.join(DIRECT_LANE_ACK_DIRECTORY);
        write_current_ack(&fixture);
        let name_a = "a".repeat(32);
        let name_b = "b".repeat(32);
        let path_a = directory.join(format!(".workspace-readiness-{name_a}.live"));
        let path_b = directory.join(format!(".workspace-readiness-{name_b}.live"));
        let a = lock_file(&path_a);
        let b = lock_file(&path_b);
        let identity_a = publication_binding(&fixture, workspace, &name_a, &a);
        let mut identity_b = publication_binding(&fixture, workspace, &name_b, &b);
        identity_b["workspaces"] = json!([workspace, compiled]);

        for (accepted, expected) in [
            (identity_a.clone(), name_a.as_str()),
            (identity_b.clone(), name_b.as_str()),
        ] {
            let ack: Value =
                serde_json::from_slice(&push(&fixture, Some(accepted)).unwrap()).unwrap();
            assert_eq!(ack["workspace_readiness_publication"], expected);
            assert_eq!(ready(&name_a), expected == name_a);
            assert_eq!(ready(&name_b), expected == name_b);
        }
        assert!(ready_for(compiled, &name_b));
        assert!(!ready_for(compiled, &name_a));
        assert!(!ready_for(unregistered, &name_b));
        let input = fixture.root.join("absent.toml");
        fs::write(&input, b"# changed after publication").unwrap();
        assert!(!ready_for(compiled, &name_b));
        fs::remove_file(input).unwrap();
        assert!(ready_for(compiled, &name_b));

        // A vanished binding cannot borrow B's lock even though the same
        // generation, digest, workspace and shared ACK are still live.
        fs2::FileExt::unlock(&a).unwrap();
        assert!(!ready(&name_a));
        assert!(ready(&name_b));
        push(&fixture, Some(identity_a)).unwrap();
        assert!(!ready(&name_a));
        assert!(!ready(&name_b));
        fs2::FileExt::try_lock_shared(&a).unwrap();
        assert!(!ready(&name_a));
        push(&fixture, Some(identity_b)).unwrap();
        assert!(ready(&name_b));

        // Replacement is rejected even when the old inode still exists
        // and another live lock appears at the same pathname.
        fs::remove_file(&path_b).unwrap();
        let _replacement = lock_file(&path_b);
        assert!(!ready(&name_b));
        assert!(!ready_for(compiled, &name_b));

        let legacy: Value =
            serde_json::from_slice(&push(&fixture, Some(binding(&fixture, workspace))).unwrap())
                .unwrap();
        assert!(legacy.get("workspace_readiness_publication").is_none());
        assert!(fixture.store.admit_direct_lane(workspace).is_ok());
        assert!(!ready(&name_a));
        assert!(!ready(&name_b));
    }
}
