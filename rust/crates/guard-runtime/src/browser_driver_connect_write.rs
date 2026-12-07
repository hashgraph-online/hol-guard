//! Reading and writing an AI tool's settings file for `browser_driver_connect`.
//!
//! A settings file that is a link is refused, so Guard never writes wherever
//! the link points. The earlier file is copied into the Guard home first. The
//! new file is written beside the old one, the old one is read again right
//! before the move so an edit the AI tool made meanwhile is never lost, and
//! the result is read back. A new file is linked into place, which fails if
//! another program created the file in between.

use std::fs;
use std::io::{Read, Write as _};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// A refusal shown to the person: a stable code and a sentence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Failure {
    pub(crate) code: &'static str,
    pub(crate) message: String,
}

impl Failure {
    pub(crate) fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

const NEW_FILE_MODE: u32 = 0o600;
/// Most earlier copies kept per AI tool.
const KEPT_BACKUPS: usize = 8;

fn io_failure(code: &'static str, path: &Path, error: &std::io::Error) -> Failure {
    Failure::new(
        code,
        format!("{} could not be used ({error}).", path.display()),
    )
}

fn changed(path: &Path) -> Failure {
    Failure::new(
        "settings_changed",
        format!(
            "{} changed after the preview. Review the new preview and confirm again.",
            path.display()
        ),
    )
}

fn refuse_link(path: &Path) -> Result<(), Failure> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => Err(Failure::new(
            "settings_link",
            format!(
                "{} is a link, so Guard does not write it. Add the entry yourself from the preview.",
                path.display()
            ),
        )),
        Ok(metadata) if !metadata.is_file() => Err(Failure::new(
            "settings_unreadable",
            format!("{} is not a regular file.", path.display()),
        )),
        _ => Ok(()),
    }
}

/// The file's bytes, `None` when it does not exist.
pub(crate) fn read_settings(path: &Path, limit: u64) -> Result<Option<Vec<u8>>, Failure> {
    refuse_link(path)?;
    let file = match fs::File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(io_failure("settings_unreadable", path, &error)),
    };
    let mut bytes = Vec::new();
    file.take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| io_failure("settings_unreadable", path, &error))?;
    if bytes.len() as u64 > limit {
        return Err(Failure::new(
            "settings_unreadable",
            format!("{} is too large to edit safely.", path.display()),
        ));
    }
    Ok(Some(bytes))
}

pub(crate) struct Write<'a> {
    pub(crate) path: &'a Path,
    pub(crate) guard_home: &'a Path,
    pub(crate) harness: &'a str,
    pub(crate) before: Option<&'a [u8]>,
    pub(crate) after: &'a [u8],
}

fn stamp() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_nanos());
    format!("{nanos:020}-{}", std::process::id())
}

#[cfg(unix)]
fn mode_of(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(path).map_or(NEW_FILE_MODE, |metadata| {
        metadata.permissions().mode() & 0o777
    })
}

#[cfg(not(unix))]
fn mode_of(_path: &Path) -> u32 {
    NEW_FILE_MODE
}

fn create_private(path: &Path, bytes: &[u8], mode: u32) -> std::io::Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(mode);
    }
    #[cfg(not(unix))]
    let _ = mode;
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

fn private_dir(path: &Path) -> std::io::Result<()> {
    fs::create_dir_all(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// Where earlier copies of one AI tool's settings are kept.
pub(crate) fn backups_dir(guard_home: &Path, harness: &str) -> PathBuf {
    guard_home
        .join("browser")
        .join("connect-backups")
        .join(harness)
}

fn save_backup(write: &Write<'_>) -> Result<(), Failure> {
    let Some(before) = write.before else {
        return Ok(());
    };
    let directory = backups_dir(write.guard_home, write.harness);
    let copy = directory.join(format!("{}.bak", stamp()));
    private_dir(&directory)
        .and_then(|()| create_private(&copy, before, NEW_FILE_MODE))
        .map_err(|error| io_failure("backup_failed", &copy, &error))?;
    prune(&directory);
    Ok(())
}

fn prune(directory: &Path) {
    let Ok(entries) = fs::read_dir(directory) else {
        return;
    };
    let mut copies: Vec<PathBuf> = entries
        .filter_map(|entry| Some(entry.ok()?.path()))
        .filter(|path| path.extension().is_some_and(|ext| ext == "bak"))
        .collect();
    copies.sort();
    let extra = copies.len().saturating_sub(KEPT_BACKUPS);
    for old in copies.into_iter().take(extra) {
        let _ = fs::remove_file(old);
    }
}

/// Write `after` if the file still holds `before`.
pub(crate) fn write_settings(write: &Write<'_>) -> Result<(), Failure> {
    let path = write.path;
    let current = read_settings(path, u64::MAX >> 1)?;
    if current.as_deref() != write.before {
        return Err(changed(path));
    }
    save_backup(write)?;
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|error| io_failure("write_failed", parent, &error))?;
    let name = path.file_name().map_or_else(
        || "settings".to_owned(),
        |name| name.to_string_lossy().into_owned(),
    );
    let temporary = parent.join(format!(".{name}.hol-guard-{}.tmp", stamp()));
    let mode = if write.before.is_some() {
        mode_of(path)
    } else {
        NEW_FILE_MODE
    };
    create_private(&temporary, write.after, mode)
        .map_err(|error| io_failure("write_failed", &temporary, &error))?;
    let moved = publish(write, &temporary);
    let _ = fs::remove_file(&temporary);
    moved?;
    if read_settings(path, u64::MAX >> 1)?.as_deref() != Some(write.after) {
        return Err(Failure::new(
            "write_not_verified",
            format!("{} did not read back as written.", path.display()),
        ));
    }
    Ok(())
}

fn publish(write: &Write<'_>, temporary: &Path) -> Result<(), Failure> {
    let path = write.path;
    // Read again right before the move: the window for a lost edit is the move itself.
    if read_settings(path, u64::MAX >> 1)?.as_deref() != write.before {
        return Err(changed(path));
    }
    match write.before {
        Some(_) => {
            fs::rename(temporary, path).map_err(|error| io_failure("write_failed", path, &error))
        }
        None => match fs::hard_link(temporary, path) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => Err(changed(path)),
            Err(error) => Err(io_failure("write_failed", path, &error)),
        },
    }
}
