//! The secret detector's verdict on one tracked file, kept for as long as
//! the file stays the same version.
//!
//! One command's proof asks about the same file from several screens: the
//! read proof, each compound arrangement it tries, and the location gate all
//! reach the tracked-file check. The whole-file scan is the costliest step of
//! the hook, so a large committed catalog read through `jq ... | head` ran it
//! often enough to spend the hook's time budget, and the read failed closed.
//! The verdict is now kept per file version, so a command scans each file
//! once and a resident runtime scans it again only after it changes.
//!
//! A version is the path, the device, the inode, the length and both the
//! modification and the status-change time. Any write moves the status-change
//! time and no caller can set it back, so a rewritten file is never answered
//! from an older verdict. The metadata is read again after the scan, and a
//! verdict is kept only when nothing moved in between. Platforms without a
//! status-change time scan every time.

use super::{names, Tracked};
use std::path::Path;

/// Verdicts kept before the store starts over. A command names a handful of
/// files; the bound only stops a long-running runtime from growing.
#[cfg(unix)]
const MAX_REMEMBERED: usize = 256;

/// The verdict for `path`, whose index name is `rendered`.
pub(super) fn scan(path: &Path, rendered: &[u8]) -> Tracked {
    remembered(path, rendered, || scan_now(path, rendered))
}

fn scan_now(path: &Path, rendered: &[u8]) -> Tracked {
    let Ok(bytes) = std::fs::read(path) else {
        return Tracked::Unproven;
    };
    let text = String::from_utf8_lossy(&bytes);
    // A Kubernetes `Secret` holds base64 values the detector does not
    // flag, so a manifest that declares one is never a fixture, whether
    // a tool names it or a recursive search walks into it.
    // A JSON Web Key holds its private parts in one-letter members the
    // detector does not read either, so a document carrying one is held
    // the same way, whatever its name or format.
    if names::secret_object(&text) || names::private_jwk(&text) {
        return Tracked::SecretManifest;
    }
    if super::clean(&text, rendered) {
        Tracked::Clean
    } else {
        Tracked::Unproven
    }
}

#[cfg(unix)]
fn remembered(path: &Path, rendered: &[u8], scan: impl FnOnce() -> Tracked) -> Tracked {
    use std::collections::HashMap;
    use std::os::unix::fs::MetadataExt;
    use std::sync::{Mutex, OnceLock};

    type Version = (u64, u64, u64, i64, i64, i64, i64);
    type Key = (std::path::PathBuf, Vec<u8>, Version);
    static VERDICTS: OnceLock<Mutex<HashMap<Key, Tracked>>> = OnceLock::new();

    let version = |path: &Path| {
        std::fs::symlink_metadata(path).ok().map(|metadata| {
            (
                metadata.dev(),
                metadata.ino(),
                metadata.len(),
                metadata.mtime(),
                metadata.mtime_nsec(),
                metadata.ctime(),
                metadata.ctime_nsec(),
            )
        })
    };
    let Some(before) = version(path) else {
        return scan();
    };
    let key = (path.to_path_buf(), rendered.to_vec(), before);
    let verdicts = VERDICTS.get_or_init(Default::default);
    if let Some(verdict) = verdicts
        .lock()
        .ok()
        .and_then(|store| store.get(&key).copied())
    {
        return verdict;
    }
    let verdict = scan();
    if version(path) == Some(before) {
        if let Ok(mut store) = verdicts.lock() {
            if store.len() >= MAX_REMEMBERED {
                store.clear();
            }
            store.insert(key, verdict);
        }
    }
    verdict
}

#[cfg(not(unix))]
fn remembered(_path: &Path, _rendered: &[u8], scan: impl FnOnce() -> Tracked) -> Tracked {
    scan()
}

#[cfg(all(test, unix))]
mod tests {
    use super::{scan, Tracked};

    /// A verdict answers only for the version it was found on: the same
    /// file asked about twice is scanned once, and a rewrite of the same
    /// length is scanned again and keeps its finding.
    #[test]
    fn a_rewritten_file_is_scanned_again() {
        let root = std::env::temp_dir().join(format!(
            "hol-guard-scan-verdicts-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |elapsed| elapsed.as_nanos())
        ));
        std::fs::create_dir_all(&root).unwrap();
        let path = root.join("profile.sh");
        // Assembled at run time so the source holds no token-shaped literal.
        let token = ["gh", "p_", "Q7mZr2Lx9VbN", "4cTe8WkPy1Hs", "6DfJa3Ug5RoM"].concat();
        let flagged = format!("export GH_TOKEN={token}\n");
        let clean = format!("export GH_LABEL={}\n", "x".repeat(token.len()));
        assert_eq!(clean.len(), flagged.len());
        std::fs::write(&path, &clean).unwrap();
        assert_eq!(scan(&path, b"profile.sh"), Tracked::Clean);
        assert_eq!(scan(&path, b"profile.sh"), Tracked::Clean);
        std::fs::write(&path, &flagged).unwrap();
        assert_eq!(scan(&path, b"profile.sh"), Tracked::Unproven);
        std::fs::remove_dir_all(&root).ok();
    }
}
