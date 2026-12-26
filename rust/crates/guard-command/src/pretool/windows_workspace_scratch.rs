//! A trailing `> /tmp/<name>.log` that a Windows workspace run keeps in the
//! profile's temporary folder.
//!
//! Agents save a long run's output to a scratch file and print a short
//! report: `tsc --noEmit > /tmp/tsc.log 2>&1 && echo CLEAN || echo FAILED`.
//! Git Bash mounts `/tmp` on the user's `TEMP`, and the workspace sandbox
//! cannot open a file outside the workspace, so the sink writes the file
//! itself once the run has ended, as it writes a `> file` inside the root.
//!
//! The word is read as a scratch log only when it names a plain file directly
//! in the folder `TEMP` and `TMP` both name, and that folder is the profile's
//! own `AppData\Local\Temp`. A name with another directory, a leading dot or
//! an extension other than a log's keeps its review, and so does an entry
//! already there that is not a regular file.

use std::path::{Path, PathBuf};

/// The longest file name the sink writes.
const NAME_LIMIT: usize = 128;
/// The extensions a scratch log may carry.
const LOG_EXTENSIONS: &[&str] = &[".log", ".txt", ".out"];

/// The file name a `/tmp/<name>` word holds when it is a plain scratch log
/// name: ASCII letters, digits, `.`, `_` and `-`, no leading dot, no device
/// name, and a log extension.
pub(super) fn scratch_name(word: &str) -> Option<&str> {
    let name = word.strip_prefix("/tmp/")?;
    let named = name.len() <= NAME_LIMIT
        && !name.starts_with('.')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        && LOG_EXTENSIONS
            .iter()
            .any(|extension| name.len() > extension.len() && name.ends_with(extension))
        && !super::run_step::device_name(name);
    named.then_some(name)
}

/// The file `word` names in the profile's temporary folder, when it is a
/// [`scratch_name`] and `home`'s `AppData\Local\Temp` is where this process's
/// `TEMP` and `TMP` point. `None` on any other host, for any other word, and
/// for an entry that is a link, a reparse point, a directory or a device.
pub(super) fn scratch_target(word: &str, home: Option<&str>) -> Option<PathBuf> {
    let name = scratch_name(word)?;
    let spelled = super::super::chain_temporary::host_temporary_spelling(word, home);
    // The spelling changes only while TEMP and TMP are the profile folder.
    let std::borrow::Cow::Owned(spelled) = spelled else {
        return None;
    };
    let target = PathBuf::from(spelled);
    let folder = std::fs::canonicalize(target.parent()?).ok()?;
    if target.file_name()?.to_str()? != name || Some(folder.clone()) != temporary_folder() {
        return None;
    }
    entry_is_replaceable(&target).then_some(target)
}

/// The folder `TEMP` and `TMP` both resolve to.
fn temporary_folder() -> Option<PathBuf> {
    let resolve = |name: &str| std::fs::canonicalize(std::env::var_os(name)?).ok();
    let temp = resolve("TEMP")?;
    (resolve("TMP")? == temp).then_some(temp)
}

/// Whether `target` is absent or a regular file that is not a link.
fn entry_is_replaceable(target: &Path) -> bool {
    match std::fs::symlink_metadata(target) {
        Ok(metadata) => metadata.file_type().is_file() && !reparse_point(&metadata),
        Err(error) => error.kind() == std::io::ErrorKind::NotFound,
    }
}

#[cfg(windows)]
fn reparse_point(metadata: &std::fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

#[cfg(not(windows))]
fn reparse_point(_metadata: &std::fs::Metadata) -> bool {
    false
}

/// Whether `file` is exactly what [`scratch_target`] plans for its name, so a
/// step that names any other file outside the root is refused.
pub fn is_scratch_target(file: &Path, home: Option<&str>) -> bool {
    file.file_name()
        .and_then(|name| name.to_str())
        .and_then(|name| scratch_target(&format!("/tmp/{name}"), home))
        .is_some_and(|planned| planned == file)
}

#[cfg(test)]
#[path = "windows_workspace_scratch_tests.rs"]
mod tests;
