#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::os::fd::AsFd;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, TryLockError, Weak};

use nix::fcntl::{openat, AtFlags, OFlag};
use nix::sys::stat::{fstatat, Mode};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct DirectoryIdentity {
    device: u64,
    inode: u64,
}

#[derive(Debug)]
pub(crate) enum DirectoryLockError {
    Open,
    Invalid,
    NotPrivate,
    Busy,
    Failed,
    PathReplaced,
}

struct DirectoryLockInner {
    file: File,
    path: PathBuf,
    identity: DirectoryIdentity,
    transition: Mutex<()>,
}

impl Drop for DirectoryLockInner {
    fn drop(&mut self) {
        let _ = fs2::FileExt::unlock(&self.file);
    }
}

#[derive(Clone)]
pub(crate) struct DirectoryLock(Arc<DirectoryLockInner>);

pub(crate) struct DirectoryTransitionGuard<'a> {
    _guard: MutexGuard<'a, ()>,
}

struct DirectoryRegistry {
    by_identity: HashMap<DirectoryIdentity, Weak<DirectoryLockInner>>,
    by_path: HashMap<PathBuf, Weak<DirectoryLockInner>>,
}

static REGISTRY: OnceLock<Mutex<DirectoryRegistry>> = OnceLock::new();

fn registry() -> &'static Mutex<DirectoryRegistry> {
    REGISTRY.get_or_init(|| {
        Mutex::new(DirectoryRegistry {
            by_identity: HashMap::new(),
            by_path: HashMap::new(),
        })
    })
}

fn path_identity(path: &Path) -> Result<(PathBuf, DirectoryIdentity), DirectoryLockError> {
    let canonical = fs::canonicalize(path).map_err(|_| DirectoryLockError::Invalid)?;
    let opened = fs::symlink_metadata(path).map_err(|_| DirectoryLockError::Invalid)?;
    let canonical_metadata =
        fs::symlink_metadata(&canonical).map_err(|_| DirectoryLockError::Invalid)?;
    if opened.file_type().is_symlink()
        || !opened.is_dir()
        || canonical_metadata.file_type().is_symlink()
        || !canonical_metadata.is_dir()
        || opened.dev() != canonical_metadata.dev()
        || opened.ino() != canonical_metadata.ino()
        || opened.permissions().mode() & 0o077 != 0
    {
        return Err(DirectoryLockError::PathReplaced);
    }
    Ok((
        canonical,
        DirectoryIdentity {
            device: opened.dev(),
            inode: opened.ino(),
        },
    ))
}

fn open_verified_directory(
    path: &Path,
) -> Result<(File, PathBuf, DirectoryIdentity), DirectoryLockError> {
    let mut options = OpenOptions::new();
    options
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC);
    let file = options.open(path).map_err(|_| DirectoryLockError::Open)?;
    let opened = file.metadata().map_err(|_| DirectoryLockError::Invalid)?;
    let path_metadata = fs::symlink_metadata(path).map_err(|_| DirectoryLockError::Invalid)?;
    if !opened.is_dir()
        || path_metadata.file_type().is_symlink()
        || !path_metadata.is_dir()
        || opened.dev() != path_metadata.dev()
        || opened.ino() != path_metadata.ino()
    {
        return Err(DirectoryLockError::Invalid);
    }
    if opened.permissions().mode() & 0o077 != 0 {
        return Err(DirectoryLockError::NotPrivate);
    }
    let (canonical, identity) = path_identity(path)?;
    if identity.device != opened.dev() || identity.inode != opened.ino() {
        return Err(DirectoryLockError::PathReplaced);
    }
    Ok((file, canonical, identity))
}

fn same_live_lock(
    weak: Option<&Weak<DirectoryLockInner>>,
    identity: DirectoryIdentity,
    path: &Path,
) -> Result<Option<DirectoryLock>, DirectoryLockError> {
    let Some(inner) = weak.and_then(Weak::upgrade) else {
        return Ok(None);
    };
    if inner.identity != identity || inner.path != path {
        return Err(DirectoryLockError::PathReplaced);
    }
    Ok(Some(DirectoryLock(inner)))
}

pub(crate) fn acquire(path: &Path) -> Result<DirectoryLock, DirectoryLockError> {
    let (file, canonical, identity) = open_verified_directory(path)?;
    let deadline = crate::resident_state::lock_contention_deadline();
    let mut entries = loop {
        let mut entries = registry().lock().map_err(|_| DirectoryLockError::Failed)?;
        if let Some(lock) = same_live_lock(entries.by_path.get(&canonical), identity, &canonical)? {
            return Ok(lock);
        }
        if let Some(lock) =
            same_live_lock(entries.by_identity.get(&identity), identity, &canonical)?
        {
            return Ok(lock);
        }
        entries.by_path.remove(&canonical);
        entries.by_identity.remove(&identity);

        match fs2::FileExt::try_lock_exclusive(&file) {
            Ok(()) => break entries,
            Err(error) if crate::resident_state::is_lock_contention(&error) => {
                // Wait without the registry so other directories stay available.
                drop(entries);
                if !crate::resident_state::pause_for_lock_contention(deadline) {
                    return Err(DirectoryLockError::Busy);
                }
            }
            Err(_) => return Err(DirectoryLockError::Failed),
        }
    };
    let inner = Arc::new(DirectoryLockInner {
        file,
        path: canonical.clone(),
        identity,
        transition: Mutex::new(()),
    });
    entries.by_path.insert(canonical, Arc::downgrade(&inner));
    entries.by_identity.insert(identity, Arc::downgrade(&inner));
    Ok(DirectoryLock(inner))
}

impl DirectoryLock {
    pub(crate) fn revalidate(&self) -> Result<(), DirectoryLockError> {
        let (_, identity) = path_identity(&self.0.path)?;
        if identity != self.0.identity {
            return Err(DirectoryLockError::PathReplaced);
        }
        Ok(())
    }

    pub(crate) fn open_child_file(&self, name: &str) -> Result<File, DirectoryLockError> {
        if name.is_empty() || name == "." || name == ".." || name.contains('/') {
            return Err(DirectoryLockError::Invalid);
        }
        self.revalidate()?;
        let fd = openat(
            self.0.file.as_fd(),
            name,
            OFlag::O_CLOEXEC | OFlag::O_NOFOLLOW | OFlag::O_CREAT | OFlag::O_RDWR,
            Mode::from_bits_truncate(0o600),
        )
        .map_err(|_| DirectoryLockError::Open)?;
        let file = File::from(fd);
        let opened = file.metadata().map_err(|_| DirectoryLockError::Invalid)?;
        let named = fstatat(self.0.file.as_fd(), name, AtFlags::AT_SYMLINK_NOFOLLOW)
            .map_err(|_| DirectoryLockError::Invalid)?;
        let parent = self
            .0
            .file
            .metadata()
            .map_err(|_| DirectoryLockError::Invalid)?;
        if !opened.is_file()
            || named.st_mode as u64 & libc::S_IFMT as u64 != libc::S_IFREG as u64
            || opened.dev() != named.st_dev as u64
            || opened.ino() != named.st_ino
            || opened.nlink() != 1
            || opened.permissions().mode() & 0o077 != 0
            || opened.uid() != parent.uid()
        {
            return Err(DirectoryLockError::Invalid);
        }
        self.revalidate()?;
        Ok(file)
    }

    /// Enter this directory's in-process transition, waiting out momentary
    /// contention the same way the directory and transition-file locks do.
    ///
    /// A resident serves many requests at once, and a policy publish, an
    /// approval-authority read and a workspace review all take this
    /// transition. Failing at the first collision turned ordinary overlap into
    /// `native_approval_authority_busy`, and a hook arriving before the
    /// publisher's next attempt was refused with no review to approve. The wait
    /// stays bounded, so a holder that never returns, including the same thread
    /// re-entering, still reads as busy rather than hanging.
    pub(crate) fn try_transition(
        &self,
    ) -> Result<DirectoryTransitionGuard<'_>, DirectoryLockError> {
        self.revalidate()?;
        let deadline = crate::resident_state::lock_contention_deadline();
        let guard = loop {
            match self.0.transition.try_lock() {
                Ok(guard) => break guard,
                Err(TryLockError::WouldBlock) => {
                    if !crate::resident_state::pause_for_lock_contention(deadline) {
                        return Err(DirectoryLockError::Busy);
                    }
                }
                Err(TryLockError::Poisoned(_)) => return Err(DirectoryLockError::Failed),
            }
        };
        self.revalidate()?;
        Ok(DirectoryTransitionGuard { _guard: guard })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn root(label: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!(
            "hol-guard-state-directory-lock-{label}-{}-{}",
            std::process::id(),
            crate::unique_nanos::unique_nanos()
        ));
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        root
    }

    #[test]
    fn last_reference_retains_kernel_barrier() {
        let root = root("retention");
        let first = acquire(&root).unwrap();
        let last = first.clone();
        drop(first);
        let probe = OpenOptions::new().read(true).open(&root).unwrap();
        assert!(fs2::FileExt::try_lock_exclusive(&probe).is_err());
        drop(last);
        fs2::FileExt::try_lock_exclusive(&probe).unwrap();
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn acquire_waits_out_a_descriptor_copy_that_closes_promptly() {
        let root = root("prompt-release");
        let copy = OpenOptions::new().read(true).open(&root).unwrap();
        fs2::FileExt::try_lock_exclusive(&copy).unwrap();
        let release = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(40));
            drop(copy);
        });
        let lock = acquire(&root).unwrap();
        release.join().unwrap();
        drop(lock);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn acquire_reports_busy_when_contention_outlasts_the_wait() {
        let root = root("held");
        let holder = OpenOptions::new().read(true).open(&root).unwrap();
        fs2::FileExt::try_lock_exclusive(&holder).unwrap();
        assert!(matches!(acquire(&root), Err(DirectoryLockError::Busy)));
        drop(holder);
        drop(acquire(&root).unwrap());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn transition_waits_out_another_thread_that_finishes_promptly() {
        let root = root("transition-overlap");
        let lock = acquire(&root).unwrap();
        let (entered, held) = std::sync::mpsc::channel();
        std::thread::scope(|scope| {
            let holder = lock.clone();
            scope.spawn(move || {
                let _guard = holder.try_transition().unwrap();
                entered.send(()).unwrap();
                std::thread::sleep(std::time::Duration::from_millis(40));
            });
            held.recv().unwrap();
            lock.try_transition().unwrap();
        });
        drop(lock);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn transition_reports_busy_when_the_holder_outlasts_the_wait() {
        let root = root("transition-held");
        let lock = acquire(&root).unwrap();
        let held = lock.try_transition().unwrap();
        assert!(matches!(
            lock.try_transition(),
            Err(DirectoryLockError::Busy)
        ));
        drop(held);
        drop(lock.try_transition().unwrap());
        drop(lock);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn path_replacement_is_rejected_while_barrier_is_live() {
        let root = root("replacement");
        let old = root.with_extension("old");
        let lock = acquire(&root).unwrap();
        fs::rename(&root, &old).unwrap();
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(matches!(
            acquire(&root),
            Err(DirectoryLockError::PathReplaced)
        ));
        assert!(matches!(
            lock.try_transition(),
            Err(DirectoryLockError::PathReplaced)
        ));
        drop(lock);
        fs::remove_dir_all(root).unwrap();
        fs::remove_dir_all(old).unwrap();
    }
}
