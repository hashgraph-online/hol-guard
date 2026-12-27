//! Descriptor-rooted discovery without file reads, symlinks or hardlink aliases.
use super::sealed_folders::{Shared, Tally, Trust};
use super::walk_units::{Ahead, Unit};
use super::BoundaryResult as Result;
use guard_command::secret_path_walk::SecretPathWalk;
use nix::dir::Dir;
use nix::fcntl::{open, openat, AtFlags, OFlag};
use nix::sys::stat::{fstatat, Mode};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::CString;
use std::fs::File;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Instant;

const MAX_ENTRIES: usize = 240_000;
const PROTECTED: &[&str] = &[".ssh", ".aws", ".docker", ".kube", ".gnupg", ".hol-guard"];
const MESSAGE: &str = "Linux workspace could not be indexed safely.";
const ENTRY_BUDGET: &str = "Linux workspace discovery exceeds its entry budget.";
const TIME_BUDGET: &str = "Linux workspace discovery exceeds its time budget.";
pub(super) type Candidates = BTreeMap<String, BTreeSet<PathBuf>>;
/// An admitted regular file and the device/inode identity it was indexed with.
pub(super) type Grant = (PathBuf, u64, u64);

pub(super) struct Frame {
    pub(super) path: PathBuf,
    pub(super) file: File,
    pub(super) names: std::vec::IntoIter<CString>,
    pub(super) tally: Tally,
}
impl Frame {
    /// Buffers the directory's child names in descending raw-byte order, so
    /// grants come out in the same order whatever the filesystem's readdir
    /// order is. `remaining` is the entry budget left after every name already
    /// visited or still buffered by an ancestor frame, so the whole stack never
    /// holds more than the budget; a directory that would push past it fails
    /// before the walk visits any of its children, since every buffered name
    /// is visited (and counted) unless the walk fails first.
    pub(super) fn new(
        path: PathBuf,
        file: File,
        remaining: usize,
        deadline: Instant,
        tally: impl FnOnce(&Path, &std::fs::Metadata, usize) -> Tally,
    ) -> Result<Self> {
        let metadata = file.metadata().map_err(|_| MESSAGE)?;
        let duplicate = file.try_clone().map_err(|_| MESSAGE)?;
        let directory = Dir::from_fd(duplicate.into()).map_err(|_| MESSAGE)?;
        let mut names = Vec::new();
        for entry in directory {
            if Instant::now() >= deadline {
                return Err(TIME_BUDGET);
            }
            let entry = entry.map_err(|_| MESSAGE)?;
            let name = entry.file_name();
            if name.to_bytes() == b"." || name.to_bytes() == b".." {
                continue;
            }
            if names.len() >= remaining {
                return Err(ENTRY_BUDGET);
            }
            names.push(name.to_owned());
        }
        names.sort_unstable_by(|left, right| right.as_bytes().cmp(left.as_bytes()));
        if Instant::now() >= deadline {
            return Err(TIME_BUDGET);
        }
        let tally = tally(&path, &metadata, names.len());
        Ok(Self {
            path,
            file,
            names: names.into_iter(),
            tally,
        })
    }
}

pub(super) fn protected(path: &Path, name: &str, secrets: &SecretPathWalk) -> Result<bool> {
    let text = path.to_str().ok_or(MESSAGE)?;
    // Every name on the list starts with a dot in any spelling of its case.
    Ok(
        (name.starts_with('.') && PROTECTED.contains(&name.to_lowercase().as_str()))
            || secrets.is_secret(text, name),
    )
}

pub(super) fn child(parent: &File, name: &std::ffi::CStr, device: u64, inode: u64) -> Result<File> {
    let descriptor = openat(
        parent,
        name,
        OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
        Mode::empty(),
    )
    .map_err(|_| MESSAGE)?;
    let file = File::from(descriptor);
    let opened = file.metadata().map_err(|_| MESSAGE)?;
    if (opened.dev(), opened.ino()) != (device, inode) {
        return Err("Linux workspace changed during discovery.");
    }
    Ok(file)
}

// libc uses signed dev_t on macOS and unsigned dev_t on Linux. Both become
// the same unsigned identity reported by std::fs::Metadata and the wire DTO.
pub(super) fn collect(root: &Path, limit: usize, deadline: Instant) -> Result<Value> {
    let (grants, _) = collect_with_candidates(root, limit, deadline)?;
    Ok(Value::Array(
        grants
            .into_iter()
            .map(|(path, device, inode)| json!({"path":path,"device":device,"inode":inode}))
            .collect(),
    ))
}

/// Where one lenient subtree of a system folder began, so a subtree that would push the walk past
/// its entry budget can be dropped whole instead of failing the folder.
struct Checkpoint {
    path: PathBuf,
    depth: usize,
    visited: usize,
    grants: usize,
    folders: usize,
    names: usize,
}

/// What a walk may do, and what it shares with the other walks of the launch.
#[derive(Clone, Copy)]
pub(super) struct Bounds<'a> {
    pub(super) limit: usize,
    pub(super) deadline: Instant,
    pub(super) lenient_depth: usize,
    pub(super) unit_limit: usize,
    pub(super) required: &'a [PathBuf],
    pub(super) records: &'a Mutex<Shared>,
    /// Whether this walk runs beside others, in no certain order.
    pub(super) beside: bool,
    pub(super) trust: &'a Trust,
    pub(super) secrets: &'a SecretPathWalk<'a>,
}

/// What one walk found below its first folder.
#[derive(Default)]
pub(super) struct Found {
    pub(super) visited: usize,
    pub(super) grants: Vec<Grant>,
    /// The name and folder of every file and link a program could load.
    pub(super) names: Vec<(String, PathBuf)>,
    /// The largest folders that one rule can grant, and whether the first folder is all of it.
    pub(super) folders: Vec<Grant>,
    pub(super) whole: bool,
}

/// Forgets everything the walk added since `mark` and keeps `depth` frames on the stack.
fn roll_back(
    mark: Checkpoint,
    stack: &mut Vec<Frame>,
    visited: &mut usize,
    buffered: &mut usize,
    grants: &mut Vec<Grant>,
    folders: &mut Vec<Grant>,
    names: &mut Vec<(String, PathBuf)>,
) {
    stack.truncate(mark.depth);
    *visited = mark.visited;
    *buffered = stack.iter().map(|frame| frame.names.len()).sum();
    grants.truncate(mark.grants);
    folders.truncate(mark.folders);
    names.truncate(mark.names);
}

/// The folders each name was found in. Built once, because every folder added to a set by itself
/// is compared with many others.
fn by_name(mut names: Vec<(String, PathBuf)>) -> Candidates {
    names.sort_by(|(one, _), (other, _)| one.cmp(other));
    let mut found: Vec<(String, Vec<PathBuf>)> = Vec::new();
    for (name, folder) in names {
        match found.last_mut().filter(|(last, _)| *last == name) {
            Some((_, folders)) => folders.push(folder),
            None => found.push((name, vec![folder])),
        }
    }
    found
        .into_iter()
        .map(|(name, folders)| (name, folders.into_iter().collect()))
        .collect()
}

pub(super) fn collect_with_candidates(
    root: &Path,
    limit: usize,
    deadline: Instant,
) -> Result<(Vec<Grant>, Candidates)> {
    let records = Mutex::default();
    walk(root, limit, deadline, 0, limit, &[], &records)
}

/// Discovery for a system library folder. A subtree that would push the walk past `limit` is
/// left ungranted as a whole, so a program cannot read a file in it, instead of the run failing
/// for every command. `depth` is how many folders down the dropped subtree starts: 1 for the
/// children of `root`, 2 when `root` only holds the system folders (for example `/usr/local`
/// above `/usr/local/lib`). A subtree with more than `unit_limit` entries is dropped too, even
/// when the folder as a whole fits, so a few huge vendor trees cannot crowd out the libraries a
/// program loads from the plan's overall budget. Granting less never widens what the box can read. The workspace and
/// the runtime folders a program needs still use `collect_with_candidates`, which fails when it
/// cannot grant everything. A subtree holding a `required` path is never dropped.
#[cfg(test)]
pub(super) fn collect_system_with_candidates(
    root: &Path,
    limit: usize,
    deadline: Instant,
    depth: usize,
    unit_limit: usize,
    required: &[PathBuf],
) -> Result<(Vec<Grant>, Candidates)> {
    if depth == 0 || unit_limit == 0 {
        return Err("Invalid Linux workspace discovery boundary.");
    }
    let records = Mutex::default();
    walk(root, limit, deadline, depth, unit_limit, required, &records)
}

/// A subtree that holds, or is, a path the run cannot start without (an executable image, its
/// loader, a runtime folder) is never dropped: the walk fails as a strict one would.
fn needed(unit: &Path, required: &[PathBuf]) -> bool {
    required.iter().any(|path| path.starts_with(unit))
}

/// The walk behind the collectors. `records` holds the package files this
/// launch has verified: walks that run side by side share it and its bounds. The largest folders
/// that one rule can grant are added to it when the walk is done.
#[allow(clippy::unnecessary_cast)]
pub(super) fn walk(
    root: &Path,
    limit: usize,
    deadline: Instant,
    lenient_depth: usize,
    unit_limit: usize,
    required: &[PathBuf],
    records: &Mutex<Shared>,
) -> Result<(Vec<Grant>, Candidates)> {
    if !root.is_absolute() || limit == 0 || limit > MAX_ENTRIES {
        return Err("Invalid Linux workspace discovery boundary.");
    }
    if root.canonicalize().map_err(|_| MESSAGE)? != root
        || root.components().any(|part| {
            let text = part.as_os_str().to_string_lossy().to_lowercase();
            PROTECTED.contains(&text.as_str()) || text == ".env" || text.starts_with(".env.")
        })
    {
        return Err("Linux workspace is not a canonical nonsensitive directory.");
    }
    let descriptor = open(
        root,
        OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
        Mode::empty(),
    )
    .map_err(|_| MESSAGE)?;
    let trust: Trust = records.lock().map_err(|_| MESSAGE)?.trust.clone();
    let tally = |path: &Path, metadata: &std::fs::Metadata, names| {
        Tally::new(&trust, path, metadata, None, names, (0, 0))
    };
    let first = Frame::new(
        root.to_path_buf(),
        File::from(descriptor),
        limit,
        deadline,
        tally,
    )?;
    let bounds = Bounds {
        limit,
        deadline,
        lenient_depth,
        unit_limit,
        required,
        records,
        beside: false,
        trust: &trust,
        secrets: &SecretPathWalk::new(root),
    };
    let mut found = run(first, &bounds)?;
    let mut records = records.lock().map_err(|_| MESSAGE)?;
    records.folders.append(&mut found.folders);
    drop(records);
    Ok((found.grants, by_name(found.names)))
}

/// Walks everything below the folder `first`.
#[allow(clippy::unnecessary_cast)]
pub(super) fn run(first: Frame, bounds: &Bounds) -> Result<Found> {
    let Bounds {
        limit,
        deadline,
        lenient_depth,
        unit_limit,
        required,
        trust,
        secrets,
        ..
    } = *bounds;
    // Names read into a frame but not yet visited, across the whole stack.
    let mut buffered = first.names.len();
    let mut stack = vec![first];
    let mut visited = 0;
    let mut whole = false;
    let mut grants = Vec::new();
    let mut folders: Vec<Grant> = Vec::new();
    let mut names: Vec<(String, PathBuf)> = Vec::new();
    let mut checkpoint: Option<Checkpoint> = None;
    let mut ahead = Ahead::default();
    if lenient_depth == 1 {
        ahead = super::walk_units::ahead(&stack[0], bounds);
    }
    loop {
        let unit_parent = lenient_depth > 0 && stack.len() == lenient_depth;
        let Some(frame) = stack.last_mut() else {
            break;
        };
        if Instant::now() >= deadline {
            return Err(TIME_BUDGET);
        }
        let Some(owned) = frame.names.next() else {
            if let Some(done) = stack.pop() {
                whole = done.tally.close(done.path, grants.len(), &mut folders);
                if let Some(parent) = stack.last_mut().filter(|_| whole) {
                    parent.tally.proven();
                }
            }
            if lenient_depth > 0 && stack.len() == lenient_depth {
                checkpoint = None;
            }
            continue;
        };
        let name = owned.as_c_str();
        buffered -= 1;
        visited += 1;
        let over_unit = checkpoint
            .as_ref()
            .is_some_and(|mark| visited - mark.visited > unit_limit);
        if visited > limit || over_unit {
            if let Some(mark) = checkpoint.take() {
                if needed(&mark.path, required) {
                    return Err(ENTRY_BUDGET);
                }
                roll_back(
                    mark,
                    &mut stack,
                    &mut visited,
                    &mut buffered,
                    &mut grants,
                    &mut folders,
                    &mut names,
                );
                continue;
            }
            return Err(ENTRY_BUDGET);
        }
        let path = frame
            .path
            .join(std::ffi::OsStr::from_bytes(name.to_bytes()));
        let metadata =
            fstatat(&frame.file, name, AtFlags::AT_SYMLINK_NOFOLLOW).map_err(|_| MESSAGE)?;
        let kind = metadata.st_mode & libc::S_IFMT;
        // Grants and candidate names travel as JSON strings. A non-UTF-8 name
        // cannot be represented or matched by DT_NEEDED, so the entry and any
        // subtree under it stay ungranted instead of aborting discovery.
        let Ok(text) = name.to_str() else {
            continue;
        };
        if protected(&path, text, secrets)? {
            continue;
        }
        // Asked once: an environment's files are hashed against a bound.
        #[allow(clippy::unnecessary_cast)]
        let plain =
            kind == libc::S_IFREG && super::system_links::grantable(&path, metadata.st_nlink);
        #[allow(clippy::unnecessary_cast)]
        let readable = plain
            || kind == libc::S_IFREG
                && super::walk_units::package_file(
                    &path,
                    (metadata.st_dev as u64, metadata.st_ino as u64),
                    bounds,
                )?;
        if plain {
            #[allow(clippy::unnecessary_cast)]
            frame
                .tally
                .file(trust, metadata.st_uid, metadata.st_mode as u32);
        }
        if kind == libc::S_IFLNK || readable {
            names.push((text.to_owned(), frame.path.clone()));
        }
        if kind == libc::S_IFLNK {
            frame.tally.proven();
            continue;
        }
        if kind == libc::S_IFDIR {
            let identity = (metadata.st_dev as u64, metadata.st_ino as u64);
            let unit = unit_parent.then(|| ahead.units.remove(name)).flatten();
            let unit = unit.filter(|(walked, unit): &Unit| {
                *walked == identity && visited + buffered + unit.visited <= limit
            });
            if let Some((_, mut unit)) = unit {
                visited += unit.visited;
                grants.append(&mut unit.grants);
                folders.append(&mut unit.folders);
                names.append(&mut unit.names);
                if unit.whole {
                    frame.tally.proven();
                }
                continue;
            }
            let file = child(
                &frame.file,
                name,
                metadata.st_dev as u64,
                metadata.st_ino as u64,
            )?;
            // Counting names is far cheaper than reading each file's identity,
            // which a subtree that is dropped in the end would waste.
            let skipped = |path: &Path, name: &str| protected(path, name, secrets).unwrap_or(true);
            if unit_parent
                && (ahead.too_large(name, identity)
                    || super::subtree_size::exceeds(&file, &path, unit_limit, deadline, skipped)?)
            {
                if needed(&path, required) {
                    return Err(ENTRY_BUDGET);
                }
                continue;
            }
            let mark = Checkpoint {
                path: if unit_parent {
                    path.clone()
                } else {
                    PathBuf::new()
                },
                depth: lenient_depth,
                visited,
                grants: grants.len(),
                folders: folders.len(),
                names: names.len(),
            };
            let so_far = (grants.len(), folders.len());
            let tally = |path: &Path, metadata: &std::fs::Metadata, names| {
                Tally::new(trust, path, metadata, Some(&frame.tally), names, so_far)
            };
            let remaining = limit - visited - buffered;
            let child_frame = match Frame::new(path, file, remaining, deadline, tally) {
                Ok(child_frame) => child_frame,
                Err(ENTRY_BUDGET) if lenient_depth > 0 => {
                    if !unit_parent {
                        if let Some(mark) = checkpoint.take() {
                            if needed(&mark.path, required) {
                                return Err(ENTRY_BUDGET);
                            }
                            roll_back(
                                mark,
                                &mut stack,
                                &mut visited,
                                &mut buffered,
                                &mut grants,
                                &mut folders,
                                &mut names,
                            );
                            continue;
                        }
                        return Err(ENTRY_BUDGET);
                    }
                    if needed(&mark.path, required) {
                        return Err(ENTRY_BUDGET);
                    }
                    continue;
                }
                Err(message) => return Err(message),
            };
            buffered += child_frame.names.len();
            if unit_parent {
                checkpoint = Some(mark);
            }
            stack.push(child_frame);
            if stack.len() == lenient_depth {
                ahead = super::walk_units::ahead(&stack[lenient_depth - 1], bounds);
            }
        } else if readable {
            grants.push((path, metadata.st_dev as u64, metadata.st_ino as u64));
        }
    }
    Ok(Found {
        visited,
        grants,
        names,
        folders,
        whole,
    })
}
