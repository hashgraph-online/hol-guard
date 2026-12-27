//! Copies a process left behind because it was stopped before it could delete
//! them. The next run deletes them.
use crate::windows::publish_changes::linked;
use guard_runtime_windows_process::owned_exactly_by_current_user;
use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::fs::OpenOptionsExt;
use std::path::Path;
use std::time::{Duration, SystemTime};

pub(super) const ENTROPY: usize = 12;
const PREFIX: &str = "hol-guard-box-";
/// The file a run keeps open inside its copy's folder. Beside the copies, so
/// no command sees it.
const HELD: &str = "held";
/// A folder younger than this may be one another run is still making.
pub(super) const AGE: Duration = Duration::from_secs(60 * 60);
/// The most folders one run deletes, so a start is not held up for long.
const MOST: usize = 4;

pub(super) fn name(entropy: &[u8; ENTROPY]) -> String {
    format!("{PREFIX}{}", hex::encode(entropy))
}

/// Says that a copy is in use. Windows closes the file when the process ends,
/// however it ends.
pub(super) struct Held {
    _file: File,
}

impl Held {
    pub(super) fn new(directory: &Path) -> io::Result<Self> {
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .share_mode(0)
            .open(directory.join(HELD))?;
        Ok(Self { _file: file })
    }
}

/// Deletes the folders in `scratch` that a run of this user made at least
/// `age` ago and that no run holds. Whatever cannot be judged stays.
pub(super) fn sweep(scratch: &Path, age: Duration) {
    let Ok(entries) = std::fs::read_dir(scratch) else {
        return;
    };
    let mut left = MOST;
    for entry in entries.flatten() {
        if left == 0 {
            return;
        }
        let path = entry.path();
        if entry.file_name().to_str().is_some_and(named) && abandoned(&path, age) {
            left -= 1;
            // Removes a link itself, never what it leads to.
            let _ = std::fs::remove_dir_all(&path);
        }
    }
}

fn named(name: &str) -> bool {
    name.strip_prefix(PREFIX).is_some_and(|rest| {
        rest.len() == ENTROPY * 2
            && rest
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    })
}

fn abandoned(path: &Path, age: Duration) -> bool {
    let old = std::fs::symlink_metadata(path).is_ok_and(|metadata| {
        metadata.is_dir()
            && !linked(&metadata)
            && metadata
                .created()
                .ok()
                .and_then(|made| SystemTime::now().duration_since(made).ok())
                .is_some_and(|passed| passed >= age)
    });
    old && owned_exactly_by_current_user(path) && !in_use(path)
}

/// Whether a run still holds the folder. A folder without the file was left
/// before the run could make it.
fn in_use(path: &Path) -> bool {
    match OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(path.join(HELD))
    {
        Ok(_) => false,
        Err(error) => error.kind() != io::ErrorKind::NotFound,
    }
}
