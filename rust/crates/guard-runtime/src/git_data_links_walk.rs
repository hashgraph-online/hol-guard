//! Finding Git's data under a root, and the links inside it.

use std::collections::{HashSet, VecDeque};
use std::ffi::{OsStr, OsString};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use nix::dir::Dir;
use nix::errno::Errno;
use nix::fcntl::{openat, AtFlags, OFlag, AT_FDCWD};
use nix::sys::stat::{fchmod, fchmodat, fstat, fstatat, FchmodatFlags, Mode, SFlag};

use super::Unchecked;

const DIRECTORY: OFlag = OFlag::O_RDONLY
    .union(OFlag::O_DIRECTORY)
    .union(OFlag::O_NOFOLLOW)
    .union(OFlag::O_CLOEXEC);

/// The entries and time one check may spend, over all its threads.
pub(super) struct Budget {
    left: AtomicUsize,
    deadline: Instant,
}

impl Budget {
    pub(super) fn new((entries, time): (usize, Duration)) -> Self {
        Self {
            left: AtomicUsize::new(entries),
            deadline: Instant::now() + time,
        }
    }

    pub(super) fn spend(&self) -> Result<(), Unchecked> {
        // Never below nothing: a search may go on after it ran out.
        let spent = |left: usize| left.checked_sub(1);
        let left = self
            .left
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, spent)
            .unwrap_or(0);
        if left <= 1 || Instant::now() > self.deadline {
            return Err(Unchecked {
                too_large: true,
                detail: "the folder holds more than can be checked in time".to_owned(),
            });
        }
        Ok(())
    }
}

pub(super) fn unreadable(path: &Path) -> Unchecked {
    Unchecked::new(format!("{} could not be read", super::shown(path)))
}

fn gone(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
    )
}

/// What a search left out, for a caller that goes on without it.
#[derive(Default)]
pub(super) struct Missed {
    /// Not searched to the end, with all that is below them.
    pub(super) folders: HashSet<PathBuf>,
    /// The search ran out of entries or time.
    pub(super) too_large: bool,
    /// Never opened again, whatever its permissions are.
    pub(super) closed: HashSet<PathBuf>,
}

impl Missed {
    pub(super) fn add(&mut self, folder: PathBuf, too_large: bool) {
        self.folders.insert(folder);
        self.too_large |= too_large;
    }
}

/// Large folders that seldom hold a repository of their own, searched last.
const SEARCHED_LAST: &[&str] = &["node_modules", "target", ".venv", "venv"];

/// Every outermost Git folder at or below `root`: one named `.git`, or one
/// Git would take by its `HEAD`. Links are never followed. With `repair`, a
/// folder a run closed to its owner is opened again so it can be searched.
pub(super) fn git_folders(
    root: &Path,
    budget: &Budget,
    repair: bool,
) -> Result<Vec<PathBuf>, Unchecked> {
    search(
        root,
        budget,
        repair,
        &mut |unchecked, _, _| Err(unchecked),
        &HashSet::new(),
    )
}

/// The same, going on past what cannot be read, up to the budget. What was
/// left out is added to `missed`.
pub(super) fn git_folders_reached(
    root: &Path,
    budget: &Budget,
    repair: bool,
    missed: &mut Missed,
) -> Vec<PathBuf> {
    let closed = std::mem::take(&mut missed.closed);
    let found = search(
        root,
        budget,
        repair,
        &mut |unchecked, directory, pending| {
            missed.add(directory.to_path_buf(), unchecked.too_large);
            if unchecked.too_large {
                missed.folders.extend(pending.drain(..));
            }
            Ok(())
        },
        &closed,
    );
    missed.closed = closed;
    // The closure above never stops the search.
    found.unwrap_or_default()
}

type Problem<'a> =
    dyn FnMut(Unchecked, &Path, &mut VecDeque<PathBuf>) -> Result<(), Unchecked> + 'a;

fn search(
    root: &Path,
    budget: &Budget,
    repair: bool,
    problem: &mut Problem<'_>,
    closed: &HashSet<PathBuf>,
) -> Result<Vec<PathBuf>, Unchecked> {
    let mut found = Vec::new();
    let mut pending = VecDeque::from([root.to_path_buf()]);
    'folders: while let Some(directory) = pending.pop_back() {
        let repair = repair && !closed.contains(&directory);
        if repair {
            // One that lists its names but opens none hides a `HEAD`.
            reopen(&directory, 0o500);
        }
        let entries = match std::fs::read_dir(&directory) {
            Ok(entries) => entries,
            Err(error) if gone(&error) => continue,
            Err(_) => {
                problem(unreadable(&directory), &directory, &mut pending)?;
                continue;
            }
        };
        let before = found.len();
        let mut below = Vec::new();
        let mut is_git = false;
        for entry in entries {
            if let Err(unchecked) = budget.spend() {
                problem(unchecked, &directory, &mut pending)?;
                continue 'folders;
            }
            let entry = match entry {
                Ok(entry) => entry,
                Err(error) if gone(&error) => continue,
                Err(_) => {
                    problem(unreadable(&directory), &directory, &mut pending)?;
                    continue 'folders;
                }
            };
            let name = entry.file_name();
            if name.as_bytes().eq_ignore_ascii_case(b"HEAD") {
                is_git |= guard_command::restricted_pytest::is_git_folder_head(&entry.path());
            }
            match entry.file_type() {
                Ok(kind) if kind.is_dir() => {
                    if name.as_bytes().eq_ignore_ascii_case(b".git") {
                        found.push(entry.path());
                    } else {
                        below.push(entry.path());
                    }
                }
                Ok(_) => {}
                Err(error) if gone(&error) => {}
                // Closed while it was being listed: list it again in full.
                Err(_) if repair && reopen(&directory, 0o500) => {
                    found.truncate(before);
                    pending.push_back(directory);
                    continue 'folders;
                }
                Err(_) => {
                    problem(unreadable(&directory), &directory, &mut pending)?;
                    continue 'folders;
                }
            }
        }
        if is_git {
            // Its own `.git` folders, found above, are inside it.
            found.retain(|folder| folder.parent() != Some(directory.as_path()));
            found.push(directory);
            continue;
        }
        for folder in below {
            let name = folder.file_name().unwrap_or_default();
            if SEARCHED_LAST.iter().any(|late| name == *late) {
                pending.push_front(folder);
            } else {
                pending.push_back(folder);
            }
        }
    }
    Ok(found)
}

/// Give the owner back the permissions `needed` on `directory`, never through a
/// link. Whether anything was changed.
fn reopen(directory: &Path, needed: u32) -> bool {
    let Ok(metadata) = std::fs::symlink_metadata(directory) else {
        return false;
    };
    if !metadata.is_dir() || metadata.mode() & needed == needed {
        return false;
    }
    let mode = (metadata.mode() & 0o7777) | needed;
    fchmodat(
        AT_FDCWD,
        directory,
        Mode::from_bits_truncate(owner_bits(mode)),
        FchmodatFlags::NoFollowSymlink,
    )
    .is_ok()
}

#[allow(clippy::unnecessary_cast)] // The type differs between Unix targets.
fn owner_bits(mode: u32) -> nix::libc::mode_t {
    mode as nix::libc::mode_t
}

/// The device and inode of the folder at `path`, reached through no link.
pub(super) fn identity(path: &Path) -> Option<(u64, u64)> {
    let descriptor = open(path).ok()?;
    let stat = fstat(&descriptor).ok()?;
    Some(numbers(&stat))
}

#[allow(clippy::unnecessary_cast)] // The types differ between Unix targets.
fn numbers(stat: &nix::sys::stat::FileStat) -> (u64, u64) {
    (stat.st_dev as u64, stat.st_ino as u64)
}

/// Open an absolute path one component at a time, so none may be a link.
pub(super) fn open(path: &Path) -> nix::Result<OwnedFd> {
    let mut current = openat(AT_FDCWD, "/", DIRECTORY, Mode::empty())?;
    for part in path.components() {
        match part {
            Component::RootDir => {}
            Component::Normal(part) => {
                current = openat(current.as_fd(), part, DIRECTORY, Mode::empty())?;
            }
            _ => return Err(Errno::EINVAL),
        }
    }
    Ok(current)
}

/// Open `parts` below `folder`, through no link.
pub(super) fn open_below(folder: BorrowedFd<'_>, parts: &[&[u8]]) -> nix::Result<OwnedFd> {
    let mut current = nix::unistd::dup(folder)?;
    for part in parts {
        let part = OsStr::from_bytes(part);
        current = openat(current.as_fd(), part, DIRECTORY, Mode::empty())?;
    }
    Ok(current)
}

pub(super) struct FoundLink {
    /// Relative to its Git folder.
    pub(super) at: Vec<u8>,
    pub(super) dev: u64,
    pub(super) ino: u64,
}

pub(super) struct FoundLinks {
    pub(super) descriptor: OwnedFd,
    pub(super) dev: u64,
    pub(super) ino: u64,
    pub(super) links: Vec<FoundLink>,
}

/// Every link inside the Git folder `folder`. `None` when it is not there.
pub(super) fn links(
    folder: &Path,
    budget: &Budget,
    repair: bool,
) -> Result<Option<FoundLinks>, Unchecked> {
    let descriptor = match open(folder) {
        Ok(descriptor) => descriptor,
        Err(Errno::ENOENT | Errno::ENOTDIR | Errno::ELOOP) => return Ok(None),
        Err(_) if repair && reopen(folder, 0o700) => {
            open(folder).map_err(|_| unreadable(folder))?
        }
        Err(_) => return Err(unreadable(folder)),
    };
    let stat = fstat(&descriptor).map_err(|_| unreadable(folder))?;
    let mut links = Vec::new();
    let mut level = vec![Vec::new()];
    while !level.is_empty() {
        let read = |part: &[Vec<u8>]| links_in(folder, descriptor.as_fd(), part, budget, repair);
        let mut below = Vec::new();
        for part in shared(&level, &read) {
            let (found, folders) = part?;
            links.extend(found);
            below.extend(folders);
        }
        level = below;
    }
    let (dev, ino) = numbers(&stat);
    Ok(Some(FoundLinks {
        descriptor,
        dev,
        ino,
        links,
    }))
}

/// More threads than this gained little when measured.
const THREADS: usize = 4;
/// Fewer folders than this for each thread are not worth a thread.
const LEAST: usize = 32;

/// The links some folders hold, and the folders right below them.
type Level = Result<(Vec<FoundLink>, Vec<Vec<u8>>), Unchecked>;

/// Read one level of folders on several threads, in the order of `level`. A
/// repository's loose objects lie in hundreds of folders beside each other.
fn shared(level: &[Vec<u8>], read: &(impl Fn(&[Vec<u8>]) -> Level + Sync)) -> Vec<Level> {
    let threads = THREADS.min(level.len() / LEAST);
    if threads < 2 {
        return vec![read(level)];
    }
    std::thread::scope(|scope| {
        let running: Vec<_> = level
            .chunks(level.len().div_ceil(threads))
            .map(|part| {
                let named = std::thread::Builder::new().name("git-links".to_owned());
                (part, named.spawn_scoped(scope, move || read(part)))
            })
            .collect();
        running
            .into_iter()
            .map(|(part, thread)| match thread {
                Ok(thread) => thread.join().unwrap_or_else(|_| {
                    Err(Unchecked::new("the search did not finish".to_owned()))
                }),
                Err(_) => read(part),
            })
            .collect()
    })
}

fn links_in(
    folder: &Path,
    descriptor: BorrowedFd<'_>,
    level: &[Vec<u8>],
    budget: &Budget,
    repair: bool,
) -> Level {
    let mut links = Vec::new();
    let mut below = Vec::new();
    for relative in level {
        let parts: Vec<&[u8]> = relative
            .split(|byte| *byte == b'/')
            .filter(|part| !part.is_empty())
            .collect();
        let here = folder.join(OsStr::from_bytes(relative));
        let directory = match open_below(descriptor, &parts) {
            Ok(directory) => directory,
            Err(Errno::ENOENT | Errno::ENOTDIR | Errno::ELOOP) => continue,
            Err(_) if repair && reopen(&here, 0o700) => {
                open_below(descriptor, &parts).map_err(|_| unreadable(&here))?
            }
            Err(_) => return Err(unreadable(&here)),
        };
        if repair {
            let held = fstat(&directory).map_err(|_| unreadable(&here))?;
            let mode = Mode::from_bits_truncate(held.st_mode);
            if !mode.contains(Mode::S_IRWXU) {
                fchmod(&directory, mode | Mode::S_IRWXU).map_err(|_| unreadable(&here))?;
            }
        }
        for (name, is_directory, link) in entries(directory, &here, budget)? {
            let mut at = relative.clone();
            if !at.is_empty() {
                at.push(b'/');
            }
            at.extend_from_slice(name.as_bytes());
            if is_directory {
                below.push(at);
            } else if let Some((dev, ino)) = link {
                links.push(FoundLink { at, dev, ino });
            }
        }
    }
    Ok((links, below))
}

/// A name, whether it is a folder, and a link's device and inode.
type Listed = (OsString, bool, Option<(u64, u64)>);

/// What one folder holds. Each name is counted as it is read, so a folder of
/// any size never takes more memory than the bound allows.
fn entries(directory: OwnedFd, here: &Path, budget: &Budget) -> Result<Vec<Listed>, Unchecked> {
    let held = nix::unistd::dup(&directory).map_err(|_| unreadable(here))?;
    let mut listing = Dir::from_fd(directory).map_err(|_| unreadable(here))?;
    let mut listed = Vec::new();
    for entry in listing.iter() {
        let entry = entry.map_err(|_| unreadable(here))?;
        let name = entry.file_name().to_bytes();
        if name == b"." || name == b".." {
            continue;
        }
        budget.spend()?;
        let name = OsString::from_vec(name.to_vec());
        let listed_as = entry.file_type();
        if listed_as == Some(nix::dir::Type::File) {
            listed.push((name, false, None));
            continue;
        }
        if listed_as == Some(nix::dir::Type::Directory) {
            listed.push((name, true, None));
            continue;
        }
        let stat = match fstatat(&held, name.as_os_str(), AtFlags::AT_SYMLINK_NOFOLLOW) {
            Ok(stat) => stat,
            Err(Errno::ENOENT) => continue,
            Err(_) => return Err(unreadable(here)),
        };
        let kind = SFlag::from_bits_truncate(stat.st_mode) & SFlag::S_IFMT;
        let link = (kind == SFlag::S_IFLNK).then(|| numbers(&stat));
        listed.push((name, kind == SFlag::S_IFDIR, link));
    }
    Ok(listed)
}
