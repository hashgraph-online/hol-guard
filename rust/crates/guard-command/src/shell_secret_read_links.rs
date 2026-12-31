//! A shell read of a file that is another name of a credential.
//!
//! A hard link gives a file a second name, and a name says nothing about the
//! file behind it: `notes/linked.txt` can be the same file as `.env`. The
//! read review matches names, so without this check `cat notes/linked.txt`
//! printed the credential and only the redaction after the command ran
//! stood in the way.
//!
//! A file with one link has no other name, so the check costs one `stat` for
//! nearly every read. For a file with more than one link, the workspace and
//! the credential stores in the home folder are searched for a name the read
//! review would stop with the same file identity. The search is bounded;
//! package trees and `.git` are skipped, since package managers and Git link
//! files there on purpose and a search through them would run out of budget
//! on every read of a linked package file.
//!
//! What the search skips cannot hide a credential name. A file inside the
//! workspace, and outside those skipped trees, is proven ordinary only when
//! the search found every one of its names: a name it never reached, in a
//! package tree, past the depth bound, in an unreadable folder or outside
//! the searched roots, could be a credential.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::shell_secret_read_support::{classify_secret_path, sensitive_basename_labels};

/// The most directory entries one check reads.
const MAX_ENTRIES: usize = 20_000;
/// The longest one check may take.
const MAX_WALK: Duration = Duration::from_millis(150);
/// How deep under the workspace the search goes.
const MAX_DEPTH: usize = 8;
/// The most entries of a project one search reads for credentials beside it.
const MAX_PROJECT_ENTRIES: usize = 5_000;
/// How many folders above a search are looked at for its repository.
const MAX_ANCESTORS: usize = 64;
/// Directories the workspace search does not enter.
const SKIPPED: [&str; 6] = [
    "node_modules",
    ".git",
    "target",
    ".venv",
    "venv",
    "__pycache__",
];
/// Credential folders under the home folder, searched two levels deep. A
/// folder that keeps its keys deeper is listed beside the one that holds it:
/// reading every store further down meets large caches on each search.
const HOME_STORES: &[&str] = &[
    ".ssh",
    ".aws",
    ".config/gh",
    ".docker",
    ".docker/contexts/tls",
    ".kube",
    ".gnupg",
    ".azure",
    ".config/gcloud",
    ".password-store",
    ".git-credential-cache",
    ".cache/git/credential",
];
/// Credential files at fixed places under the home folder: every fixed
/// location the read classifier names outside the stores above. A file in a
/// skipped package tree is not held to the name count, so these are the
/// names that cover it. The home folder's own files are listed as well; a
/// credential known only by its own file name in a folder below it is not
/// searched for.
const HOME_FILES: &[&str] = &[
    ".netrc",
    ".git-credentials",
    ".vault-token",
    ".npmrc",
    ".pypirc",
    ".env",
    ".pgpass",
    ".codex/auth.json",
    ".cargo/credentials",
    ".cargo/credentials.toml",
    ".gem/credentials",
    ".m2/settings.xml",
    ".gradle/gradle.properties",
    ".composer/auth.json",
    ".config/composer/auth.json",
    ".pip/pip.conf",
    ".config/pip/pip.conf",
    ".config/git/credentials",
    ".config/containers/auth.json",
    ".nuget/NuGet/NuGet.Config",
];

/// Every credential of the home folder that has a fixed place, including
/// each file name that is a credential wherever it lies.
fn home_files(home: &Path) -> impl Iterator<Item = PathBuf> + '_ {
    HOME_FILES
        .iter()
        .chain(sensitive_basename_labels().keys())
        .map(|name| home.join(name))
}

/// The search ran out of budget, or finished without reaching every name of
/// the file, so it proves nothing either way.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Spent;

/// One file, whatever its name: device and inode, or volume and file ID.
#[cfg(unix)]
type FileKey = (u64, u64);
#[cfg(windows)]
type FileKey = String;

/// The identity and link count of the regular file at `path`. With
/// `follow`, a symbolic link at the leaf is resolved; without it, a link is
/// not a regular file.
#[cfg(unix)]
fn identity(path: &Path, follow: bool) -> Option<(FileKey, u64)> {
    use std::os::unix::fs::MetadataExt;
    let metadata = if follow {
        std::fs::metadata(path)
    } else {
        std::fs::symlink_metadata(path)
    }
    .ok()?;
    metadata
        .is_file()
        .then(|| ((metadata.dev(), metadata.ino()), metadata.nlink()))
}

#[cfg(windows)]
fn identity(path: &Path, follow: bool) -> Option<(FileKey, u64)> {
    let (id, links) = guard_runtime_windows_process::regular_file_id(path, follow).ok()?;
    Some((id.to_hex(), u64::from(links)))
}

/// The credential `resolved` is another name of, when the search finds one.
/// Exhaustion is not proof that no protected name exists.
#[cfg(any(unix, windows))]
pub(crate) fn linked_secret_name(
    resolved: &Path,
    cwd: Option<&Path>,
    home_dir: Option<&Path>,
) -> Result<Option<String>, Spent> {
    let Some((key, links)) = identity(resolved, true) else {
        return Ok(None);
    };
    if links < 2 {
        return Ok(None);
    }
    let quick = HashSet::from([quick_key(resolved, &key)]);
    let files = HashSet::from([key]);
    let mut search = Search::new(&files, quick, cwd, home_dir);
    if let Some(found) = search.run()? {
        return Ok(Some(found));
    }
    let accountable = cwd.is_some_and(|root| inside_searched_tree(resolved, root));
    if accountable && (search.names.len() as u64) < links {
        return Err(Spent);
    }
    Ok(None)
}

#[cfg(not(any(unix, windows)))]
pub(crate) fn linked_secret_name(
    _resolved: &Path,
    _cwd: Option<&Path>,
    _home_dir: Option<&Path>,
) -> Result<Option<String>, Spent> {
    Ok(None)
}

/// Whether any of `files`, given by device and inode, is another name of a
/// credential. A search that runs out of budget answers `true`: only a
/// finished search proves none is.
#[cfg(unix)]
pub(crate) fn any_linked_secret(
    files: &HashSet<(u64, u64)>,
    cwd: Option<&Path>,
    home_dir: Option<&Path>,
) -> bool {
    if files.is_empty() {
        return false;
    }
    let quick = files.iter().map(|(_, inode)| *inode).collect();
    !matches!(Search::new(files, quick, cwd, home_dir).run(), Ok(None))
}

/// Whether `path` is a GnuPG lock: `pubring.kbx.lock` and `.#lk0x...` are two
/// names of one file that holds a process number and a host name. A key that
/// was also linked under such a name still counts under its own.
fn gnupg_lock(path: &Path) -> bool {
    path.components().any(|part| part.as_os_str() == ".gnupg")
        && path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.starts_with(".#lk") || name.contains(".lock"))
}

/// The credentials a recursive search below one folder could print under
/// another name: those with more than one name in the home folder's stores
/// and in the project the folder belongs to.
///
/// A credential nearly always has one name, so the set is empty and the
/// search costs nothing more. Only a match found here stops a search. A
/// store or project too large to read in the budget adds what was read,
/// nearest its top first, since refusing every search in a large project
/// would protect no named file. This is a second line of defense: making
/// such a link is itself reviewed, and Git does not carry one.
#[derive(Default)]
pub(crate) struct LinkedCredentials {
    found: HashSet<FileKey>,
    /// Those of `found` that belong to the home folder.
    home: HashSet<FileKey>,
}

impl LinkedCredentials {
    /// Those the home folder's own files and stores name.
    pub(crate) fn in_home(home: &Path) -> Self {
        let mut found = Self::default();
        for file in home_files(home) {
            found.add(&file, Some(home));
        }
        // The home folder's own files are listed, not only looked up: some,
        // such as `identity.p12`, are known by their extension. That listing
        // has its own budget, so a crowded store cannot use it up.
        let top = vec![(home.to_path_buf(), 0)];
        found.read(top, MAX_ENTRIES, Some(home), |_| false);
        let stores = HOME_STORES.iter().map(|store| (home.join(store), 2));
        found.read(stores.collect(), MAX_ENTRIES, Some(home), |_| false);
        found.home.clone_from(&found.found);
        found
    }

    /// Those the project `base` holds, nearest its top first. Package trees
    /// and `.git` are left out, as in the search a direct read makes.
    /// `ordinary` answers for a name that no rule can match.
    pub(crate) fn in_project(
        base: &Path,
        home_dir: Option<&Path>,
        ordinary: fn(&str) -> bool,
    ) -> Self {
        let mut found = Self::default();
        let folders = vec![(base.to_path_buf(), MAX_DEPTH)];
        found.read(folders, MAX_PROJECT_ENTRIES, home_dir, ordinary);
        found
    }

    /// The project a search of `root` belongs to: its repository, or without
    /// one the working folder that holds it, or else the folder above it. A
    /// folder that holds the home folder is not a project, so there only
    /// `root` itself is.
    pub(crate) fn project<'a>(
        root: &'a Path,
        cwd: Option<&Path>,
        home_dir: Option<&Path>,
    ) -> &'a Path {
        let above = |folder: &&Path| folder != &root && Some(*folder) == cwd;
        root.ancestors()
            .take(MAX_ANCESTORS)
            .find(|folder| std::fs::symlink_metadata(folder.join(".git")).is_ok())
            .or_else(|| root.ancestors().find(above))
            .or_else(|| root.parent())
            .filter(|base| home_dir.is_none_or(|home| !home.starts_with(base)))
            .unwrap_or(root)
    }

    pub(crate) fn merge(&mut self, other: Self) {
        self.found.extend(other.found);
        self.home.extend(other.home);
    }

    /// Adds what each folder lists, down to the depth given beside it.
    fn read(
        &mut self,
        folders: Vec<(PathBuf, usize)>,
        limit: usize,
        home_dir: Option<&Path>,
        ordinary: fn(&str) -> bool,
    ) {
        let mut pending = std::collections::VecDeque::from(folders);
        let started = Instant::now();
        let mut entries = 0;
        while let Some((folder, deeper)) = pending.pop_front() {
            let Ok(listing) = std::fs::read_dir(&folder) else {
                continue;
            };
            // Below a credential folder every name counts. Elsewhere a name no
            // rule can match is passed over without a `stat`.
            let probe = folder.join("x");
            let kept = classify_secret_path(&probe.to_string_lossy(), None, home_dir).is_some();
            for entry in listing.flatten() {
                entries += 1;
                if entries > limit || started.elapsed() > MAX_WALK {
                    return;
                }
                let name = entry.file_name();
                let name = name.to_string_lossy();
                match entry.file_type() {
                    // A credential that is a symbolic link is the file it
                    // leads to, wherever that is kept.
                    Ok(kind) if !kind.is_dir() && (kept || !ordinary(&name)) => {
                        self.add(&entry.path(), home_dir);
                    }
                    Ok(kind)
                        if kind.is_dir() && deeper > 0 && !SKIPPED.contains(&name.as_ref()) =>
                    {
                        pending.push_back((entry.path(), deeper - 1));
                    }
                    _ => {}
                }
            }
        }
    }

    fn add(&mut self, path: &Path, home_dir: Option<&Path>) {
        // The link count comes first: one `stat` settles nearly every file.
        let Some((key, _)) = identity(path, true).filter(|(_, links)| *links >= 2) else {
            return;
        };
        if !gnupg_lock(path)
            && classify_secret_path(&path.to_string_lossy(), None, home_dir).is_some()
        {
            self.found.insert(key);
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.found.is_empty()
    }

    /// Whether `path` leads to one of these credentials. A project's own
    /// credential under a name that says so, such as an ignored `.env`, is
    /// for the checks that read names. One of the home folder counts under
    /// any name, since those checks pass over test fixtures.
    pub(crate) fn hold(&self, path: &Path) -> bool {
        !self.is_empty()
            && identity(path, true).is_some_and(|(key, _)| {
                self.home.contains(&key)
                    || self.found.contains(&key)
                        && classify_secret_path(&path.to_string_lossy(), None, None).is_none()
            })
    }
}

/// Whether `resolved` lies under the workspace, outside the trees the search
/// skips: every name of such a file is one the search should reach.
#[cfg(any(unix, windows))]
fn inside_searched_tree(resolved: &Path, cwd: &Path) -> bool {
    let Ok(root) = cwd.canonicalize() else {
        return false;
    };
    resolved.strip_prefix(&root).is_ok_and(|relative| {
        !relative
            .components()
            .any(|part| SKIPPED.contains(&part.as_os_str().to_string_lossy().as_ref()))
    })
}

/// A value read from a directory entry for free, which every name of the
/// file shares: the inode on Unix, the size on Windows.
#[cfg(unix)]
fn quick_key(_path: &Path, key: &FileKey) -> u64 {
    key.1
}

#[cfg(windows)]
fn quick_key(path: &Path, _key: &FileKey) -> u64 {
    std::fs::metadata(path).map_or(u64::MAX, |metadata| metadata.len())
}

#[cfg(unix)]
fn entry_quick_key(entry: &std::fs::DirEntry) -> Option<u64> {
    use std::os::unix::fs::DirEntryExt;
    Some(entry.ino())
}

#[cfg(windows)]
fn entry_quick_key(entry: &std::fs::DirEntry) -> Option<u64> {
    entry.metadata().ok().map(|metadata| metadata.len())
}

#[cfg(any(unix, windows))]
struct Search<'a> {
    files: &'a HashSet<FileKey>,
    quick: HashSet<u64>,
    cwd: Option<&'a Path>,
    home_dir: Option<&'a Path>,
    /// The names of the file the search reached.
    names: HashSet<PathBuf>,
    entries: usize,
    started: Instant,
}

#[cfg(any(unix, windows))]
impl<'a> Search<'a> {
    fn new(
        files: &'a HashSet<FileKey>,
        quick: HashSet<u64>,
        cwd: Option<&'a Path>,
        home_dir: Option<&'a Path>,
    ) -> Self {
        Self {
            files,
            quick,
            cwd,
            home_dir,
            names: HashSet::new(),
            entries: 0,
            started: Instant::now(),
        }
    }

    fn run(&mut self) -> Result<Option<String>, Spent> {
        let mut roots = Vec::new();
        if let Some(home) = self.home_dir {
            for file in home_files(home) {
                if let Some(found) = self.same_file(&file) {
                    return Ok(Some(found));
                }
            }
            roots.extend(
                HOME_STORES
                    .iter()
                    .map(|store| (home.join(store), MAX_DEPTH - 2)),
            );
            roots.push((home.to_path_buf(), MAX_DEPTH));
        }
        roots.extend(self.cwd.map(|root| (root.to_path_buf(), 0)));
        self.walk(roots)
    }

    /// The credential `path` names, when it is the file being read. Every
    /// name of the file is recorded, credential or not.
    fn same_file(&mut self, path: &Path) -> Option<String> {
        let (key, _) = identity(path, false)?;
        if !self.files.contains(&key) {
            return None;
        }
        self.names.insert(path.to_path_buf());
        classify_secret_path(&path.to_string_lossy(), self.cwd, self.home_dir).map(|m| m.path)
    }

    fn spent(&mut self) -> bool {
        self.entries += 1;
        self.entries > MAX_ENTRIES || self.started.elapsed() > MAX_WALK
    }

    /// Search breadth first, so the names near each root, where credentials
    /// live, are checked before the budget can run out in a deep tree.
    fn walk(&mut self, roots: Vec<(PathBuf, usize)>) -> Result<Option<String>, Spent> {
        let mut pending: std::collections::VecDeque<_> = roots.into();
        while let Some((directory, depth)) = pending.pop_front() {
            let Ok(entries) = std::fs::read_dir(&directory) else {
                continue;
            };
            for entry in entries.flatten() {
                if self.spent() {
                    return Err(Spent);
                }
                let Ok(kind) = entry.file_type() else {
                    continue;
                };
                if kind.is_file() {
                    if !entry_quick_key(&entry).is_some_and(|quick| self.quick.contains(&quick)) {
                        continue;
                    }
                    if let Some(found) = self.same_file(&entry.path()) {
                        return Ok(Some(found));
                    }
                } else if kind.is_dir()
                    && depth < MAX_DEPTH
                    && !SKIPPED.contains(&entry.file_name().to_string_lossy().as_ref())
                {
                    pending.push_back((entry.path(), depth + 1));
                }
            }
        }
        Ok(None)
    }
}

#[cfg(all(test, any(unix, windows)))]
#[path = "shell_secret_read_links_tests.rs"]
mod tests;
