//! The note a launcher keeps in the Guard home while its box runs.

use std::io::{Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Component, Path, PathBuf};
use std::time::SystemTime;

use serde::{Deserialize, Serialize};

pub(super) const VERSION: u32 = 1;
const MAX_BYTES: u64 = 64 * 1024 * 1024;
const NOTICE: &str = "notice";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Folder {
    pub(super) path: Vec<u8>,
    pub(super) dev: u64,
    pub(super) ino: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Link {
    pub(super) dev: u64,
    pub(super) ino: u64,
    pub(super) at: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Record {
    pub(super) version: u32,
    pub(super) owner: u32,
    pub(super) roots: Vec<Vec<u8>>,
    pub(super) later: Vec<Vec<u8>>,
    pub(super) folders: Vec<Folder>,
    pub(super) links: Vec<Link>,
    pub(super) marks: Option<[Vec<u8>; 2]>,
    /// The box could write a new repository: check any that is not in
    /// `folders` for hooks and settings that start a program.
    #[serde(default)]
    pub(super) new_repositories: bool,
    /// Folders the search before the run did not finish.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(super) missed: Vec<Vec<u8>>,
    /// Seconds since 1970 when that search began.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub(super) started: u64,
}

fn is_zero(value: &u64) -> bool {
    *value == 0
}

fn plain(bytes: &[u8]) -> Option<&Path> {
    let path = Path::new(std::ffi::OsStr::from_bytes(bytes));
    let normal = |part: Component<'_>| matches!(part, Component::RootDir | Component::Normal(_));
    (path.is_absolute() && path.parent().is_some() && path.components().all(normal)).then_some(path)
}

impl Record {
    /// Whether this note is about a tree at, above or below one of `roots`.
    pub(super) fn concerns(&self, roots: &[PathBuf]) -> bool {
        self.roots.iter().filter_map(|own| plain(own)).any(|own| {
            roots
                .iter()
                .any(|root| root.starts_with(own) || own.starts_with(root))
        })
    }

    /// Nothing in a note may lead outside the roots it names, and its box
    /// marks may only be files this Guard home made for a run.
    fn sound(&self, guard_home: &Path) -> bool {
        let roots: Option<Vec<&Path>> = self.roots.iter().map(|root| plain(root)).collect();
        let Some(roots) = roots.filter(|roots| !roots.is_empty()) else {
            return false;
        };
        let runs = std::fs::canonicalize(guard_home.join("contained-runs")).ok();
        self.version == VERSION
            && self.later.iter().all(|root| plain(root).is_some())
            && self.missed.iter().all(|missed| {
                plain(missed).is_some_and(|path| roots.iter().any(|root| path.starts_with(root)))
            })
            && self.folders.iter().all(|folder| {
                plain(&folder.path)
                    .is_some_and(|path| roots.iter().any(|root| path.starts_with(root)))
            })
            && self.marks.iter().flatten().all(|mark| {
                plain(mark).is_some_and(|mark| mark.parent() == runs.as_deref() && runs.is_some())
            })
    }
}

/// The notes in `directory`, oldest name first.
pub(super) fn list(directory: &Path) -> Vec<PathBuf> {
    named(directory, "json")
}

fn named(directory: &Path, extension: &str) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(directory) else {
        return Vec::new();
    };
    let mut paths: Vec<PathBuf> = entries
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|found| found == extension))
        .collect();
    paths.sort();
    paths
}

/// `Ok(None)` when the note went away, `Err` when it is not one to trust.
pub(super) fn read(guard_home: &Path, path: &Path) -> Result<Option<Record>, ()> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(path);
    let file = match file {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(()),
    };
    if !file.metadata().is_ok_and(|metadata| metadata.is_file()) {
        return Err(());
    }
    let mut bytes = Vec::new();
    file.take(MAX_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| ())?;
    if bytes.len() as u64 > MAX_BYTES {
        return Err(());
    }
    let written: Record = serde_json::from_slice(&bytes).map_err(|_| ())?;
    written.sound(guard_home).then_some(Some(written)).ok_or(())
}

pub(super) fn reject(path: &Path) {
    let mut aside = path.as_os_str().to_owned();
    aside.push(".rejected");
    let _ = std::fs::rename(path, aside);
}

fn unique() -> String {
    let nanos = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |since| since.as_nanos());
    format!("{nanos}-{}", std::process::id())
}

fn create(directory: &Path, extension: &str, bytes: &[u8]) -> std::io::Result<PathBuf> {
    let name = unique();
    let partial = directory.join(format!("{name}.partial"));
    let path = directory.join(format!("{name}.{extension}"));
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&partial)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    std::fs::rename(&partial, &path)?;
    Ok(path)
}

/// Write a note whole, or not at all.
pub(super) fn write(directory: &Path, written: &Record) -> std::io::Result<PathBuf> {
    let bytes = serde_json::to_vec(written)?;
    if bytes.len() as u64 > MAX_BYTES {
        return Err(std::io::ErrorKind::FileTooLarge.into());
    }
    create(directory, "json", &bytes)
}

/// Keep what was moved while no run's output was there to say so.
pub(super) fn keep_notices(directory: &Path, notes: &[String]) {
    if !notes.is_empty() {
        let _ = create(directory, NOTICE, notes.join("\n").as_bytes());
    }
}

pub(super) fn take_notices(directory: &Path) -> Vec<String> {
    named(directory, NOTICE)
        .into_iter()
        .filter_map(|path| {
            let note = std::fs::read_to_string(&path).ok();
            let _ = std::fs::remove_file(path);
            note
        })
        .collect()
}
