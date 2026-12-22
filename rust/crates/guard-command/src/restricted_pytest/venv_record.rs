//! Package files a virtual environment shares with its installer's store.
//!
//! `uv` hard links installed packages from its cache, so those files have a
//! second name outside the box's roots, which both Linux box rules withhold.
//! Such a file is read when the package's own `RECORD` lists it with the
//! SHA-256 of the bytes it holds and its name marks no protected or
//! credential file. `uv` writes each `RECORD` itself, with one name.
//!
//! What this leaves: a `RECORD` row naming a protected file's hash would
//! admit a second name of it. That takes a link placed on purpose, and the
//! hash cannot be had quietly: Guard reviews hashing a protected file as it
//! reviews reading it (`venv_record_tests`), and the box cannot
//! open one.
//!
//! The work is bounded per environment set, by file count and by bytes. The
//! total is taken from metadata before anything is hashed, and bytes are
//! counted again as they are read. Past either bound nothing more is
//! admitted, and the command keeps its review. The bounds keep a first,
//! uncached check near one second. Nothing is kept between launches.

use std::collections::{BTreeMap, HashMap};
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};

use base64::Engine;
use regex::RegexSet;
use sha2::{Digest, Sha256};

/// The most linked package files one check reads.
const MAX_FILES: usize = 1_500;
/// The most bytes of linked package files one check reads.
const MAX_BYTES: u64 = 24 * 1024 * 1024;
/// The largest `RECORD` read.
const MAX_RECORD: u64 = 4 * 1024 * 1024;
/// The most `RECORD` bytes one check reads.
const MAX_RECORDS: u64 = 16 * 1024 * 1024;
/// The most entries the search of a workspace's environments reads.
const MAX_ENTRIES: usize = 200_000;
const PLACEHOLDER_ROOT: &str = "/w";

/// The digests a site-packages folder's `RECORD` files list, by path there.
type Listed = HashMap<PathBuf, Vec<u8>>;

/// One check's bounds and the `RECORD` files it has read.
pub struct VenvRecords {
    files: usize,
    bytes: u64,
    records: u64,
    protected: Option<RegexSet>,
    sites: BTreeMap<PathBuf, Listed>,
}

impl Default for VenvRecords {
    fn default() -> Self {
        let protected =
            super::profiles::workspace_profile::protected_patterns(Path::new(PLACEHOLDER_ROOT))
                .ok()
                .and_then(|mut patterns| {
                    patterns.extend(crate::credential_patterns::patterns());
                    RegexSet::new(&patterns).ok()
                });
        Self {
            files: MAX_FILES,
            bytes: MAX_BYTES,
            records: MAX_RECORDS,
            protected,
            sites: BTreeMap::new(),
        }
    }
}

impl VenvRecords {
    /// Whether the file `device`/`inode` at `path` holds the bytes its
    /// package's `RECORD` lists for that name.
    pub fn verifies(&mut self, path: &Path, device: u64, inode: u64) -> bool {
        self.check(path, device, inode).is_some()
    }

    fn check(&mut self, path: &Path, device: u64, inode: u64) -> Option<()> {
        let site = site_packages(path)?;
        // Only a folder of a real environment counts.
        let environment = site.ancestors().nth(3)?;
        if !std::fs::symlink_metadata(environment.join("pyvenv.cfg")).is_ok_and(|m| m.is_file()) {
            return None;
        }
        let relative = path.strip_prefix(site).ok()?;
        let name = relative.file_name()?.to_str()?;
        let text = format!("{PLACEHOLDER_ROOT}/{}", relative.to_str()?);
        if self.protected.as_ref()?.is_match(&text)
            || guard_secure_fs::credential_named_path(Path::new(name))
            || self.files == 0
        {
            return None;
        }
        if !self.sites.contains_key(site) {
            let listed = read_records(site, &mut self.records);
            self.sites.insert(site.to_path_buf(), listed);
        }
        let expected = self.sites.get(site)?.get(relative)?;
        // The very file that was found, not whatever holds its name by now.
        let (file, metadata) = open_regular(path)?;
        if metadata.dev() != device || metadata.ino() != inode || metadata.len() > self.bytes {
            return None;
        }
        self.files -= 1;
        let mut digest = Sha256::new();
        let mut reader = file.take(self.bytes + 1);
        let mut buffer = [0u8; 64 * 1024];
        loop {
            let read = reader.read(&mut buffer).ok()?;
            if read == 0 {
                break;
            }
            let Some(left) = self.bytes.checked_sub(read as u64) else {
                self.bytes = 0;
                return None;
            };
            self.bytes = left;
            digest.update(&buffer[..read]);
        }
        (digest.finalize().as_slice() == expected.as_slice()).then_some(())
    }
}

/// Whether `path` is a file below some `lib/python*/site-packages`.
pub fn in_site_packages(path: &Path) -> bool {
    site_packages(path).is_some()
}

/// `withheld` with each name in a real environment's site-packages replaced
/// by that folder, so a box hides the packages whole instead of refusing to
/// start over more names than it can hide one by one.
pub fn whole_folders(withheld: Vec<PathBuf>) -> Vec<PathBuf> {
    let mut folders = std::collections::BTreeSet::new();
    for name in withheld {
        let folder = site_packages(&name)
            .filter(|site| {
                site.ancestors()
                    .nth(3)
                    .is_some_and(|environment| environment.join("pyvenv.cfg").is_file())
            })
            .map(Path::to_path_buf);
        folders.insert(folder.unwrap_or(name));
    }
    folders.into_iter().collect()
}

fn site_packages(path: &Path) -> Option<&Path> {
    path.ancestors().skip(1).find(|folder| {
        let mut up = folder
            .components()
            .rev()
            .map(|part| part.as_os_str().to_str().unwrap_or(""));
        up.next() == Some("site-packages")
            && up.next().is_some_and(|part| part.starts_with("python"))
            && up.next() == Some("lib")
    })
}

fn open_regular(path: &Path) -> Option<(std::fs::File, std::fs::Metadata)> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .ok()?;
    let metadata = file.metadata().ok()?;
    metadata.is_file().then_some((file, metadata))
}

/// The rows of every `RECORD` in `site`. A `RECORD` that is a link, has a
/// second name, is too large or lists a path outside its environment counts
/// for nothing.
fn read_records(site: &Path, budget: &mut u64) -> Listed {
    let mut listed = Listed::new();
    let Ok(entries) = std::fs::read_dir(site) else {
        return listed;
    };
    for entry in entries.flatten() {
        let folder = entry.path();
        if folder.extension().is_none_or(|end| end != "dist-info")
            || !entry.file_type().is_ok_and(|kind| kind.is_dir())
        {
            continue;
        }
        let Some((file, metadata)) = open_regular(&folder.join("RECORD")) else {
            continue;
        };
        if metadata.nlink() != 1 || metadata.len() > MAX_RECORD.min(*budget) {
            continue;
        }
        let mut text = String::new();
        if file.take(MAX_RECORD).read_to_string(&mut text).is_err() {
            continue;
        }
        *budget = budget.saturating_sub(text.len() as u64);
        if let Some(rows) = rows(&text) {
            listed.extend(rows);
        }
    }
    listed
}

/// The rows that name a file in site-packages, or `None` when one row names a
/// path outside the environment. Console scripts are listed as `../../../bin`,
/// so a row may climb as far as the environment; it admits nothing there.
fn rows(text: &str) -> Option<Vec<(PathBuf, Vec<u8>)>> {
    let mut found = Vec::new();
    for line in text.lines().filter(|line| !line.is_empty()) {
        // path,hash,size: the path alone may hold a comma, quoted.
        let mut fields = line.rsplitn(3, ',');
        let (_, hash, path) = (fields.next()?, fields.next()?, fields.next()?);
        let path = path
            .strip_prefix('"')
            .and_then(|quoted| quoted.strip_suffix('"'))
            .map_or_else(|| path.to_owned(), |quoted| quoted.replace("\"\"", "\""));
        let path = Path::new(&path);
        // How far below (positive) or above site-packages the path stands.
        let (mut depth, mut inside) = (0i32, true);
        for part in path.components() {
            match part {
                Component::Normal(_) => depth += 1,
                Component::CurDir => {}
                Component::ParentDir => depth -= 1,
                Component::RootDir | Component::Prefix(_) => return None,
            }
            inside &= part != Component::ParentDir;
            if depth < -3 {
                return None;
            }
        }
        let digest = hash.strip_prefix("sha256=").and_then(|hash| {
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(hash)
                .ok()
        });
        if let (true, Some(digest)) = (inside, digest) {
            found.push((path.to_path_buf(), digest));
        }
    }
    Some(found)
}

/// Whether every package file with a second name, in the environments at
/// `workspace` and up to two folders below it, is one the box can read. The
/// hook asks before choosing the box, so a command it could not run there
/// gets its ordinary review instead.
pub fn venv_links_admissible(workspace: &Path) -> bool {
    let mut linked: Vec<(PathBuf, u64, u64)> = Vec::new();
    let (mut entries, mut bytes) = (0usize, 0u64);
    let mut pending: Vec<PathBuf> = Vec::new();
    for environment in environments(workspace) {
        let Ok(versions) = std::fs::read_dir(environment.join("lib")) else {
            continue;
        };
        pending.extend(versions.flatten().map(|v| v.path().join("site-packages")));
    }
    while let Some(folder) = pending.pop() {
        let Ok(listing) = std::fs::read_dir(&folder) else {
            continue;
        };
        for entry in listing.flatten() {
            entries += 1;
            // Does not follow a link.
            let Ok(metadata) = entry.metadata() else {
                continue;
            };
            if metadata.is_dir() {
                pending.push(entry.path());
            } else if metadata.is_file() && metadata.nlink() > 1 {
                bytes = bytes.saturating_add(metadata.len());
                linked.push((entry.path(), metadata.dev(), metadata.ino()));
            }
            if entries > MAX_ENTRIES || linked.len() > MAX_FILES || bytes > MAX_BYTES {
                return false;
            }
        }
    }
    if linked.is_empty() {
        return true;
    }
    let mut records = VenvRecords::default();
    linked
        .iter()
        .all(|(path, device, inode)| records.verifies(path, *device, *inode))
}

/// The folders holding a `pyvenv.cfg`: `workspace` and two levels below it.
/// One reached through a deeper link is not found here, only at launch.
pub fn environments(workspace: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut level = vec![workspace.to_path_buf()];
    let mut read = 0usize;
    for depth in 0..3 {
        let mut below = Vec::new();
        for folder in level {
            if folder.join("pyvenv.cfg").is_file() {
                found.push(folder);
                continue;
            }
            let Ok(listing) = std::fs::read_dir(&folder) else {
                continue;
            };
            for entry in listing.flatten() {
                read += 1;
                let name = entry.file_name();
                // A linked environment is found; a linked tree is not searched.
                if entry.file_type().is_ok_and(|kind| kind.is_symlink())
                    && entry.path().join("pyvenv.cfg").is_file()
                {
                    found.push(entry.path());
                }
                if depth < 2
                    && read <= MAX_ENTRIES
                    && name != ".git"
                    && name != "node_modules"
                    && entry.file_type().is_ok_and(|kind| kind.is_dir())
                {
                    below.push(entry.path());
                }
            }
        }
        level = below;
    }
    found
}

#[cfg(test)]
#[path = "venv_record_tests.rs"]
mod tests;
