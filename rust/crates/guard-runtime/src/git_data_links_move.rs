//! Moving a new link out of Git's data, or a new repository out of the
//! workspace, so that it can be put back.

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
/// The links, and the repositories, named in the message; the rest are in the restore file.
const NAMED: usize = 5;

pub(super) struct Quarantine {
    base: PathBuf,
    /// This check's own new folder, so no kept link is ever overwritten.
    held: Option<(PathBuf, OwnedFd)>,
    links: usize,
    named: String,
    repositories: usize,
    named_repositories: String,
}

impl Quarantine {
    pub(super) fn new(guard_home: &Path) -> Self {
        Self {
            base: guard_home.join(DIRECTORY),
            held: None,
            links: 0,
            named: String::new(),
            repositories: 0,
            named_repositories: String::new(),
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
        let kept = self.next_name();
        match rename_out(&parent, leaf, descriptor, OsStr::new(&kept)) {
            Ok(()) => {}
            Err(Errno::ENOENT) => return Ok(()),
            // Another volume: make the same link there, then drop this one.
            Err(Errno::EXDEV) => {
                symlinkat(target.as_os_str(), descriptor, kept.as_str()).map_err(stuck)?;
                unlinkat(&parent, leaf, UnlinkatFlags::NoRemoveDir).map_err(stuck)?;
            }
            Err(error) => return Err(stuck(error)),
        }
        let kept = held.join(kept);
        self.links += 1;
        if let Some(restore) = self.keep_restore(&kept, &original, self.links) {
            let target = shown(Path::new(&target));
            let _ = write!(self.named, "\n  {} -> {target}{restore}", shown(&original));
        }
        Ok(())
    }

    /// Move out the new repository `folder`. One named `.git` moves whole. Any
    /// other may be a folder of the reader's own files that only gained a
    /// `HEAD`, so just that file moves, and Git no longer takes the folder for
    /// a repository. Whether anything moved.
    pub(super) fn take_repository(&mut self, folder: &Path) -> Result<bool, Unchecked> {
        let named_git = folder
            .file_name()
            .is_some_and(|name| name.eq_ignore_ascii_case(".git"));
        if named_git {
            return self.take_entry(folder);
        }
        let stuck = |_| Unchecked::new(format!("{} could not be read", shown(folder)));
        let mut moved = false;
        for entry in std::fs::read_dir(folder).map_err(stuck)? {
            let entry = entry.map_err(stuck)?;
            if entry.file_name().eq_ignore_ascii_case("HEAD") {
                moved |= self.take_entry(&entry.path())?;
            }
        }
        Ok(moved)
    }

    fn take_entry(&mut self, original: &Path) -> Result<bool, Unchecked> {
        let stuck = |_| Unchecked::new(format!("{} could not be moved out", shown(original)));
        let (Some(parent), Some(leaf)) = (original.parent(), original.file_name()) else {
            return Ok(false);
        };
        let parent_fd = walk::open(parent).map_err(stuck)?;
        self.open()
            .map_err(|_| Unchecked::new("the folder for moved repositories could not be made"))?;
        let Some((held, descriptor)) = self.held.as_ref() else {
            return Ok(false);
        };
        let name = self.next_name();
        let mut kept = held.join(&name);
        match rename_out(&parent_fd, leaf, descriptor, OsStr::new(&name)) {
            Ok(()) => {}
            Err(Errno::ENOENT) => return Ok(false),
            // Another volume. A copy could be cut short, so it stays beside its
            // old place under a name Git does not look for.
            Err(Errno::EXDEV) => {
                let mut aside = leaf.to_owned();
                aside.push(".moved-by-hol-guard-");
                aside.push(held.file_name().unwrap_or_default());
                kept = parent.join(&aside);
                rename_out(&parent_fd, leaf, &parent_fd, &aside).map_err(stuck)?;
            }
            Err(error) => return Err(stuck(error)),
        }
        self.repositories += 1;
        if let Some(restore) = self.keep_restore(&kept, original, self.repositories) {
            let (from, to) = (shown(original), shown(&kept));
            let _ = write!(self.named_repositories, "\n  {from} is now {to}{restore}");
        }
        Ok(true)
    }

    fn next_name(&self) -> String {
        format!("{}", self.links + self.repositories + 1)
    }

    /// Write down how to put `kept` back. The line for the message, while the
    /// message still names each one.
    fn keep_restore(&self, kept: &Path, original: &Path, count: usize) -> Option<String> {
        let (held, _) = self.held.as_ref()?;
        // `mv` alone would move it into a folder that took its place.
        let (from, to) = (quoted(kept), quoted(original));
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
        // Any other name is only exact in the file.
        (count <= NAMED).then(|| match std::str::from_utf8(&restore) {
            Ok(restore) if !restore.chars().any(char::is_control) => {
                format!("\n    restore: {restore}")
            }
            _ => String::new(),
        })
    }

    /// What to tell the reader, when anything was moved.
    pub(super) fn report(&self) -> Vec<String> {
        let Some((held, _)) = self.held.as_ref() else {
            return Vec::new();
        };
        let restore = shown(&held.join("restore.txt"));
        let mut notes = Vec::new();
        if self.repositories > 0 {
            notes.push(format!(
                "HOL Guard moved {} new Git repositor{} out of the workspace. It appeared while a \
                 sandboxed command ran and holds a hook, or a setting that may start a program. \
                 Nothing was deleted. Read its hooks and config before putting it back; every \
                 restore command is in {restore}.{}",
                self.repositories,
                if self.repositories == 1 { "y" } else { "ies" },
                self.named_repositories
            ));
        }
        if self.links > 0 {
            notes.push(format!(
                "HOL Guard moved {} link(s) out of Git's data that were not there when a sandboxed \
                 command started. Nothing was deleted. Check where each one points before putting \
                 it back; every restore command is in {restore}.{}",
                self.links, self.named
            ));
        }
        notes
    }
}

/// Rename `leaf`, opening its folder again when the run closed it.
fn rename_out(from: &OwnedFd, leaf: &OsStr, to: &OwnedFd, kept: &OsStr) -> nix::Result<()> {
    match renameat(from, leaf, to, kept) {
        Err(Errno::EACCES | Errno::EPERM) => {
            if let Ok(stat) = fstat(from) {
                let mode = Mode::from_bits_truncate(stat.st_mode) | Mode::S_IRWXU;
                let _ = fchmod(from, mode);
            }
            renameat(from, leaf, to, kept)
        }
        done => done,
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
