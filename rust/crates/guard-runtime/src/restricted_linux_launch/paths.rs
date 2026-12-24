//! Descriptor-rooted discovery without file reads, symlinks or hardlink aliases.
use super::BoundaryResult as Result;
use guard_command::restricted_pytest::venv_record::VenvRecords;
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

struct Frame {
    path: PathBuf,
    file: File,
    names: std::vec::IntoIter<CString>,
}
impl Frame {
    /// Buffers the directory's child names in descending raw-byte order, so
    /// grants come out in the same order whatever the filesystem's readdir
    /// order is. `remaining` is the entry budget left after every name already
    /// visited or still buffered by an ancestor frame, so the whole stack never
    /// holds more than the budget; a directory that would push past it fails
    /// before the walk visits any of its children, since every buffered name
    /// is visited (and counted) unless the walk fails first.
    fn new(path: PathBuf, file: File, remaining: usize, deadline: Instant) -> Result<Self> {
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
        Ok(Self {
            path,
            file,
            names: names.into_iter(),
        })
    }
}

fn protected(path: &Path, name: &str, secrets: &SecretPathWalk) -> Result<bool> {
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
    inserted: usize,
}

/// Forgets everything the walk added since `mark` and keeps `depth` frames on the stack.
fn roll_back(
    mark: Checkpoint,
    stack: &mut Vec<Frame>,
    visited: &mut usize,
    buffered: &mut usize,
    grants: &mut Vec<Grant>,
    candidates: &mut Candidates,
    inserted: &mut Vec<(String, PathBuf)>,
) {
    stack.truncate(mark.depth);
    *visited = mark.visited;
    *buffered = stack.iter().map(|frame| frame.names.len()).sum();
    grants.truncate(mark.grants);
    for (name, parent) in inserted.drain(mark.inserted..) {
        if let Some(parents) = candidates.get_mut(&name) {
            parents.remove(&parent);
            if parents.is_empty() {
                candidates.remove(&name);
            }
        }
    }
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
/// launch has verified: walks that run side by side share it and its bounds.
#[allow(clippy::unnecessary_cast)]
pub(super) fn walk(
    root: &Path,
    limit: usize,
    deadline: Instant,
    lenient_depth: usize,
    unit_limit: usize,
    required: &[PathBuf],
    records: &Mutex<VenvRecords>,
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
    let mut stack = vec![Frame::new(
        root.to_path_buf(),
        File::from(descriptor),
        limit,
        deadline,
    )?];
    // Names read into a frame but not yet visited, across the whole stack.
    let mut buffered = stack[0].names.len();
    let mut visited = 0;
    let mut grants = Vec::new();
    let mut candidates = Candidates::new();
    let mut inserted: Vec<(String, PathBuf)> = Vec::new();
    let mut checkpoint: Option<Checkpoint> = None;
    let secrets = SecretPathWalk::new(root);
    loop {
        let unit_parent = lenient_depth > 0 && stack.len() == lenient_depth;
        let Some(frame) = stack.last_mut() else {
            break;
        };
        if Instant::now() >= deadline {
            return Err(TIME_BUDGET);
        }
        let Some(owned) = frame.names.next() else {
            stack.pop();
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
                    &mut candidates,
                    &mut inserted,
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
        if protected(&path, text, &secrets)? {
            continue;
        }
        // Asked once: an environment's files are hashed against a bound.
        #[allow(clippy::unnecessary_cast)]
        let readable = kind == libc::S_IFREG
            && (super::system_links::grantable(&path, metadata.st_nlink)
                || records.lock().is_ok_and(|mut records| {
                    records.verifies(&path, metadata.st_dev as u64, metadata.st_ino as u64)
                }));
        if kind == libc::S_IFLNK || readable {
            candidates
                .entry(text.to_owned())
                .or_default()
                .insert(frame.path.clone());
            inserted.push((text.to_owned(), frame.path.clone()));
        }
        if kind == libc::S_IFLNK {
            continue;
        }
        if kind == libc::S_IFDIR {
            let file = child(
                &frame.file,
                name,
                metadata.st_dev as u64,
                metadata.st_ino as u64,
            )?;
            // Counting names is far cheaper than reading each file's identity,
            // which a subtree that is dropped in the end would waste.
            let skipped = |path: &Path, name: &str| protected(path, name, &secrets).unwrap_or(true);
            if unit_parent
                && super::subtree_size::exceeds(&file, &path, unit_limit, deadline, skipped)?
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
                inserted: inserted.len(),
            };
            let child_frame = match Frame::new(path, file, limit - visited - buffered, deadline) {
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
                                &mut candidates,
                                &mut inserted,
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
        } else if readable {
            grants.push((path, metadata.st_dev as u64, metadata.st_ino as u64));
        }
    }
    Ok((grants, candidates))
}
