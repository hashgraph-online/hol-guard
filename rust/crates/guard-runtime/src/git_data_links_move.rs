//! Moving a new link out of Git's data, so that it can be put back.

use std::ffi::OsStr;
use std::fmt::Write as _;
use std::io::Write as _;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use nix::errno::Errno;
use nix::fcntl::{readlinkat, renameat, AtFlags};
use nix::sys::stat::{fchmod, fstat, fstatat, Mode, SFlag};
use nix::unistd::{symlinkat, unlinkat, UnlinkatFlags};

use super::{private_directory, shown, walk, Unchecked};

const DIRECTORY: &str = "quarantined-git-links";
/// The links named in the message; the rest are in the restore file.
const NAMED: usize = 5;

pub(super) struct Quarantine {
    base: PathBuf,
    /// This check's own new folder, so no kept link is ever overwritten.
    held: Option<(PathBuf, OwnedFd)>,
    moved: usize,
    named: String,
}

impl Quarantine {
    pub(super) fn new(guard_home: &Path) -> Self {
        Self {
            base: guard_home.join(DIRECTORY),
            held: None,
            moved: 0,
            named: String::new(),
        }
    }

    fn open(&mut self) -> std::io::Result<()> {
        if self.held.is_some() {
            return Ok(());
        }
        private_directory(&self.base)?;
        let nanos = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_or(0, |since| since.as_nanos());
        let path = self.base.join(format!("{nanos}-{}", std::process::id()));
        std::fs::DirBuilder::new().mode(0o700).create(&path)?;
        let path = std::fs::canonicalize(path)?;
        let descriptor = walk::open(&path)?;
        self.held = Some((path, descriptor));
        Ok(())
    }

    /// Move the link `at`, below the Git folder held by `folder_fd`.
    pub(super) fn take(
        &mut self,
        folder: &Path,
        folder_fd: &OwnedFd,
        at: &[u8],
    ) -> Result<(), Unchecked> {
        let original = folder.join(OsStr::from_bytes(at));
        let stuck = |_| Unchecked::new(format!("{} could not be moved out", shown(&original)));
        let parts: Vec<&[u8]> = at.split(|byte| *byte == b'/').collect();
        let Some((leaf, parents)) = parts.split_last() else {
            return Ok(());
        };
        let parent = match walk::open_below(folder_fd.as_fd(), parents) {
            Ok(parent) => parent,
            Err(Errno::ENOENT) => return Ok(()),
            Err(error) => return Err(stuck(error)),
        };
        let leaf = OsStr::from_bytes(leaf);
        match fstatat(&parent, leaf, AtFlags::AT_SYMLINK_NOFOLLOW) {
            Ok(stat)
                if SFlag::from_bits_truncate(stat.st_mode) & SFlag::S_IFMT == SFlag::S_IFLNK => {}
            Ok(_) | Err(Errno::ENOENT) => return Ok(()),
            Err(error) => return Err(stuck(error)),
        }
        let target = readlinkat(&parent, leaf).map_err(stuck)?;
        self.open()
            .map_err(|_| Unchecked::new("the folder for moved links could not be made"))?;
        let Some((held, descriptor)) = self.held.as_ref() else {
            return Ok(());
        };
        let kept = format!("{}", self.moved + 1);
        let mut moved = renameat(&parent, leaf, descriptor, kept.as_str());
        if matches!(moved, Err(Errno::EACCES | Errno::EPERM)) {
            // The run closed the folder to its owner.
            if let Ok(stat) = fstat(&parent) {
                let mode = Mode::from_bits_truncate(stat.st_mode) | Mode::S_IRWXU;
                let _ = fchmod(&parent, mode);
            }
            moved = renameat(&parent, leaf, descriptor, kept.as_str());
        }
        match moved {
            Ok(()) => {}
            Err(Errno::ENOENT) => return Ok(()),
            // Another volume: make the same link there, then drop this one.
            Err(Errno::EXDEV) => {
                symlinkat(target.as_os_str(), descriptor, kept.as_str()).map_err(stuck)?;
                unlinkat(&parent, leaf, UnlinkatFlags::NoRemoveDir).map_err(stuck)?;
            }
            Err(error) => return Err(stuck(error)),
        }
        self.moved += 1;
        let kept = held.join(kept);
        // `mv` alone would move the link into a folder that took its place.
        let (from, to) = (quoted(&kept), quoted(&original));
        let restore: Vec<u8> = [
            b"[ ! -e ".as_slice(),
            to.as_slice(),
            b" ] && [ ! -L ".as_slice(),
            to.as_slice(),
            b" ] && mv -n ".as_slice(),
            from.as_slice(),
            b" ".as_slice(),
            to.as_slice(),
        ]
        .concat();
        let _ = std::fs::OpenOptions::new()
            .append(true)
            .create(true)
            .open(held.join("restore.txt"))
            .and_then(|mut file| {
                file.write_all(&restore)?;
                file.write_all(b"\n")
            });
        if self.moved <= NAMED {
            let target = shown(Path::new(&target));
            let _ = write!(self.named, "\n  {} -> {target}", shown(&original));
            // Any other name is only exact in the file.
            match std::str::from_utf8(&restore) {
                Ok(restore) if !restore.chars().any(char::is_control) => {
                    let _ = write!(self.named, "\n    restore: {restore}");
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// What to tell the reader, when anything was moved.
    pub(super) fn report(&self) -> Option<String> {
        let (held, _) = self.held.as_ref().filter(|_| self.moved > 0)?;
        Some(format!(
            "HOL Guard moved {} link(s) out of Git's data that were not there when a sandboxed \
             command started. Nothing was deleted. Check where each one points before putting it \
             back; every restore command is in {}.{}",
            self.moved,
            shown(&held.join("restore.txt")),
            self.named
        ))
    }
}

/// The exact bytes of `path` as one shell word.
fn quoted(path: &Path) -> Vec<u8> {
    let mut word = vec![b'\''];
    for byte in path.as_os_str().as_bytes() {
        match byte {
            b'\'' => word.extend_from_slice(b"'\\''"),
            byte => word.push(*byte),
        }
    }
    word.push(b'\'');
    word
}
