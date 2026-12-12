//! Observe an exact publication's private lock without creating anything.
#![forbid(unsafe_code)]

use std::fs::File;
use std::io::ErrorKind;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

use guard_policy_snapshot::WorkspaceReadinessLease;
use nix::fcntl::{open, openat, OFlag};
use nix::sys::stat::Mode;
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
        let Some(lease) = binding.workspace_readiness_lease.as_ref() else {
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

pub(super) fn held(state_base: &Path, lease: &WorkspaceReadinessLease) -> bool {
    let Some(file) = open_lease(state_base, lease) else {
        return false;
    };
    // Other observers may hold a shared probe. Only the owner's exclusive
    // lock can keep a shared probe from opening the readiness lease.
    fs2::FileExt::try_lock_shared(&file).is_err_and(|error| error.kind() == ErrorKind::WouldBlock)
}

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

#[cfg(test)]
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
