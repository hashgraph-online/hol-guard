//! Package files a virtual environment shares with its installer's store.
//!
//! `uv` hard links installed packages from its cache, so those files have a
//! second name outside the box's roots, which both Linux box rules withhold.
//! Such a file is read when the package's own `RECORD` lists it with the
//! SHA-256 of the bytes it holds and its name marks no protected or
//! credential file. `uv` writes each `RECORD` itself, with one name.
//!
//! The same row admits a program the package put in the environment's `bin`,
//! such as a linter shipped as one executable. Programs have bounds of their
//! own, so a large one never hides a module, and one that is hidden asks no
//! review: only the command that starts it notices.
//!
//! What this leaves: a `RECORD` row naming a protected file's hash would
//! admit a second name of it. That takes a link placed on purpose, and the
//! hash cannot be had quietly: Guard reviews hashing a protected file as it
//! reviews reading it (`venv_record_tests`), and the box cannot
//! open one.
//!
//! The hook asks from metadata alone: every linked file has a `RECORD` row
//! of its size, within the bounds of one launch. The launch hashes. A file
//! that does not match stays hidden, so nothing unverified is readable.
//! Bytes are counted as they are read, and past a bound nothing more is
//! admitted. Nothing is kept between launches.

use std::collections::{BTreeMap, HashMap};
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};

use base64::Engine;
use regex::RegexSet;
use sha2::{Digest, Sha256};

/// The most linked package files one launch reads.
const MAX_FILES: usize = 8_000;
/// The most bytes of linked package files one launch reads.
const MAX_BYTES: u64 = 128 * 1024 * 1024;
/// The most linked programs in `bin` folders one launch reads.
const MAX_PROGRAMS: usize = 512;
/// Where a `RECORD` row names a program of its environment, from site-packages.
const PROGRAMS: &str = "../../../bin";
/// The largest `RECORD` read.
const MAX_RECORD: u64 = 4 * 1024 * 1024;
/// The most `RECORD` bytes one check reads for each kind of file.
const MAX_RECORDS: u64 = 16 * 1024 * 1024;
/// The most entries of an environment's `lib` folder searched for the
/// site-packages that list its programs.
const MAX_VERSIONS: usize = 64;
/// The most entries the search of a workspace's environments reads.
const MAX_ENTRIES: usize = 200_000;
const PLACEHOLDER_ROOT: &str = "/w";

/// The digest and size one `RECORD` row lists.
type Row = (Vec<u8>, Option<u64>);

/// The rows of each file a site-packages folder's `RECORD` files list, by path
/// there, and of each program, by its path below [`PROGRAMS`]. A distribution
/// left behind may list a name again.
type Listed = HashMap<PathBuf, Vec<Row>>;

/// What one launch may still read for one kind of file.
struct Budget {
    files: usize,
    bytes: u64,
    records: u64,
}

/// One launch's bounds, the `RECORD` files it has read and the files it has
/// verified.
pub struct VenvRecords {
    modules: Budget,
    programs: Budget,
    protected: Option<RegexSet>,
    /// By site-packages folder, with the kinds of file whose bound cut the
    /// reading short: modules, programs.
    sites: BTreeMap<PathBuf, (Listed, [bool; 2])>,
    verified: BTreeMap<PathBuf, (u64, u64)>,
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
            modules: Budget {
                files: MAX_FILES,
                bytes: MAX_BYTES,
                records: MAX_RECORDS,
            },
            programs: Budget {
                files: MAX_PROGRAMS,
                bytes: MAX_BYTES,
                records: MAX_RECORDS,
            },
            protected,
            sites: BTreeMap::new(),
            verified: BTreeMap::new(),
        }
    }
}

impl VenvRecords {
    /// Whether the file `device`/`inode` at `path` holds the bytes its
    /// package's `RECORD` lists for that name. It is hashed once.
    pub fn verifies(&mut self, path: &Path, device: u64, inode: u64) -> bool {
        if self.verified.get(path) == Some(&(device, inode)) {
            return true;
        }
        let verified = self.check(path, device, inode).is_some();
        if verified {
            self.verified.insert(path.to_path_buf(), (device, inode));
        }
        verified
    }

    /// Whether the file [`Self::verifies`] admitted is the one at `path`.
    pub fn verified(&self, path: &Path, device: u64, inode: u64) -> bool {
        self.verified.get(path) == Some(&(device, inode))
    }

    /// The rows of a real environment's `RECORD` files for `path`, without
    /// reading the file, and whether the name screens refuse to read it.
    fn listed(&mut self, path: &Path) -> Option<(Vec<Row>, bool)> {
        let name = path.file_name()?.to_str()?;
        let program = site_packages(path).is_none();
        let (sites, relative, shown) = match site_packages(path) {
            Some(site) => {
                let relative = path.strip_prefix(site).ok()?;
                (vec![site.to_path_buf()], relative.into(), relative.into())
            }
            None => (
                program_sites(path)?,
                Path::new(PROGRAMS).join(name),
                Path::new("bin").join(name),
            ),
        };
        // Only a folder of a real environment counts.
        let environment = sites.first()?.ancestors().nth(3)?;
        if !std::fs::symlink_metadata(environment.join("pyvenv.cfg")).is_ok_and(|m| m.is_file()) {
            return None;
        }
        let text = format!("{PLACEHOLDER_ROOT}/{}", shown.to_str()?);
        let refused = self.protected.as_ref()?.is_match(&text)
            || guard_secure_fs::credential_named_path(Path::new(name));
        let mut found = Vec::new();
        for site in sites {
            let listed = self.site(&site, program);
            found.extend(listed.get(&relative).into_iter().flatten().cloned());
        }
        (!found.is_empty()).then_some((found, refused))
    }

    fn site(&mut self, site: &Path, program: bool) -> &Listed {
        let kind = usize::from(program);
        let cut = self.sites.get(site).map(|(_, cut)| *cut);
        // What the bound of one kind cut short is read again for the other.
        if cut.is_none_or(|cut| cut[1 - kind] && !cut[kind]) {
            let left = if program {
                &mut self.programs
            } else {
                &mut self.modules
            };
            let (listed, whole) = read_records(site, &mut left.records);
            let (known, seen) = self.sites.entry(site.to_path_buf()).or_default();
            // A whole reading serves both. What two short ones found adds up.
            if whole {
                *known = Listed::new();
                *seen = [false; 2];
            }
            seen[kind] = !whole;
            for (path, rows) in listed {
                known.entry(path).or_default().extend(rows);
            }
        }
        &self.sites[site].0
    }

    fn check(&mut self, path: &Path, device: u64, inode: u64) -> Option<()> {
        let program = site_packages(path).is_none();
        let (expected, refused) = self.listed(path)?;
        if refused {
            return None;
        }
        // The very file that was found, not whatever holds its name by now.
        let (file, metadata) = open_regular(path)?;
        let left = if program {
            &mut self.programs
        } else {
            &mut self.modules
        };
        if metadata.dev() != device || metadata.ino() != inode || metadata.len() > left.bytes {
            return None;
        }
        left.files = left.files.checked_sub(1)?;
        let mut digest = Sha256::new();
        let mut reader = file.take(left.bytes + 1);
        let mut buffer = [0u8; 64 * 1024];
        loop {
            let read = reader.read(&mut buffer).ok()?;
            if read == 0 {
                break;
            }
            let Some(rest) = left.bytes.checked_sub(read as u64) else {
                left.bytes = 0;
                return None;
            };
            left.bytes = rest;
            digest.update(&buffer[..read]);
        }
        let held = digest.finalize();
        expected
            .iter()
            .any(|(digest, _)| digest.as_slice() == held.as_slice())
            .then_some(())
    }
}

/// The site-packages folders of the environment whose `bin` holds `path`. One
/// reached through a link belongs to another environment.
fn program_sites(path: &Path) -> Option<Vec<PathBuf>> {
    let bin = path.parent()?;
    if bin.file_name()? != "bin" {
        return None;
    }
    let folder =
        |path: &Path| std::fs::symlink_metadata(path).is_ok_and(|metadata| metadata.is_dir());
    let lib = bin.parent()?.join("lib");
    if !folder(&lib) {
        return None;
    }
    let versions = std::fs::read_dir(lib).ok()?;
    let sites = versions
        .take(MAX_VERSIONS)
        .flatten()
        .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_dir()))
        .map(|entry| entry.path().join("site-packages"))
        .filter(|site| folder(site) && site_packages(&site.join("any")) == Some(site))
        .collect();
    Some(sites)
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
/// for nothing. Also whether `site` was read to its end within `budget`.
fn read_records(site: &Path, budget: &mut u64) -> (Listed, bool) {
    let (mut listed, mut whole) = (Listed::new(), true);
    let Ok(entries) = std::fs::read_dir(site) else {
        return (listed, false);
    };
    for entry in entries {
        let Ok(entry) = entry else {
            whole = false;
            break;
        };
        let folder = entry.path();
        if folder.extension().is_none_or(|end| end != "dist-info")
            || !entry.file_type().is_ok_and(|kind| kind.is_dir())
        {
            continue;
        }
        let Some((file, metadata)) = open_regular(&folder.join("RECORD")) else {
            continue;
        };
        if metadata.nlink() != 1 || metadata.len() > MAX_RECORD {
            continue;
        }
        if metadata.len() > *budget {
            whole = false;
            continue;
        }
        let mut bytes = Vec::new();
        let read = file.take(MAX_RECORD).read_to_end(&mut bytes);
        // What was read counts, whether or not it is a list.
        *budget = budget.saturating_sub(bytes.len() as u64);
        let (Ok(_), Ok(text)) = (read, String::from_utf8(bytes)) else {
            continue;
        };
        for (path, row) in rows(&text).into_iter().flatten() {
            listed.entry(path).or_default().push(row);
        }
    }
    (listed, whole)
}

/// The rows that name a file in site-packages or a program directly in the
/// environment's `bin`, or `None` when one row names a path outside the
/// environment. Any other row that climbs admits nothing.
fn rows(text: &str) -> Option<Vec<(PathBuf, Row)>> {
    let mut found = Vec::new();
    for line in text.lines().filter(|line| !line.is_empty()) {
        // path,hash,size: the path alone may hold a comma, quoted.
        let mut fields = line.rsplitn(3, ',');
        let (size, hash, path) = (fields.next()?, fields.next()?, fields.next()?);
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
        // Directly in `bin`: three folders up and two down.
        let program = path.parent() == Some(Path::new(PROGRAMS)) && depth == -1;
        let digest = hash.strip_prefix("sha256=").and_then(|hash| {
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(hash)
                .ok()
        });
        if let (true, Some(digest)) = (inside || program, digest) {
            found.push((path.to_path_buf(), (digest, size.parse().ok())));
        }
    }
    Some(found)
}

/// Whether the box can be expected to read the packages linked into the
/// environments at `workspace` and up to two folders below it: each has a
/// `RECORD` row of its size, within the bounds of one launch. A file the name
/// screens refuse stays hidden and only needs its row. Nothing is hashed, so
/// the hook can ask before choosing the box; the launch hashes, and hides
/// what does not match.
pub fn venv_links_admissible(workspace: &Path) -> bool {
    let Some(linked) = linked_files(workspace) else {
        return false;
    };
    let mut records = VenvRecords::default();
    linked.iter().all(|file| {
        records.listed(&file.path).is_some_and(|(rows, refused)| {
            let fits = |(_, size): &Row| size.is_none_or(|size| size == file.length);
            refused || rows.iter().any(fits)
        })
    })
}

/// Whether a launch hides any package file linked into the environments at
/// `workspace`, hashing as the launch does.
pub fn venv_links_hidden(workspace: &Path) -> bool {
    let Some(linked) = linked_files(workspace) else {
        return true;
    };
    let mut records = VenvRecords::default();
    !linked
        .iter()
        .all(|file| records.verifies(&file.path, file.device, file.inode))
}

struct Linked {
    path: PathBuf,
    device: u64,
    inode: u64,
    length: u64,
}

/// The package files with a second name, or `None` past the bounds.
fn linked_files(workspace: &Path) -> Option<Vec<Linked>> {
    let mut linked = Vec::new();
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
                linked.push(Linked {
                    path: entry.path(),
                    device: metadata.dev(),
                    inode: metadata.ino(),
                    length: metadata.len(),
                });
            }
            if entries > MAX_ENTRIES || linked.len() > MAX_FILES || bytes > MAX_BYTES {
                return None;
            }
        }
    }
    Some(linked)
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
