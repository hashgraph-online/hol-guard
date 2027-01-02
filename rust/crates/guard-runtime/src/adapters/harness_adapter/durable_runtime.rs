//! A durable copy of a frozen Guard's native runtime for installed hook and
//! MCP relay commands (`native_runtime_durable.py` before it moved).
//!
//! A frozen Guard carries the native runtime as bundled data. A onefile build
//! extracts it under a per-launch `_MEI*` directory that disappears when the
//! process exits, and a Desktop app bundle can move between updates, so
//! neither path can be written into a harness command. The command instead
//! names a content-addressed copy under the Guard home, which is always
//! user-writable: `<guard_home>/native-runtime/<sha256>/<runtime name>`.
//!
//! The copy is published only from bytes that hash to the validated runtime
//! identity, and is reused only while it is a regular, owner-owned,
//! owner-executable file with the same size and digest and no group or world
//! write bit. Anything else yields `None`, so the caller keeps its fail-closed
//! launcher. A copy whose digest was verified is not hashed again in the same
//! process until its file metadata changes.

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

use sha2::{Digest, Sha256};

/// The directory under the Guard home that holds the copies.
const DIRECTORY: &str = "native-runtime";
const CHUNK_BYTES: usize = 1024 * 1024;

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct PublishRequest {
    schema: String,
    guard_home: PathBuf,
    sha256: String,
    size: u64,
}

/// Frozen callers can request a durable copy of this verified executable.
/// Neither the source nor a destination filename is accepted over stdin.
pub(crate) fn publish_self(reader: impl Read) -> Result<serde_json::Value, String> {
    let source = std::env::current_exe().map_err(|_| "durable_runtime_unavailable".to_owned())?;
    publish_request(reader, &source)
}

fn publish_request(reader: impl Read, source: &Path) -> Result<serde_json::Value, String> {
    const LIMIT: u64 = 16 * 1024;
    let invalid = || "durable_runtime_publish_invalid".to_owned();
    let mut bytes = Vec::new();
    reader
        .take(LIMIT + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| invalid())?;
    if bytes.len() as u64 > LIMIT {
        return Err(invalid());
    }
    let request: PublishRequest = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
    if request.schema != "durable-runtime-publish.v1"
        || !request.guard_home.is_absolute()
        || request.guard_home.file_name().is_none()
        || request
            .guard_home
            .components()
            .any(|part| part == std::path::Component::ParentDir)
        || !is_digest(&request.sha256)
        || request.size == 0
    {
        return Err(invalid());
    }
    let identity = Identity {
        path: source,
        size: request.size,
        sha256: &request.sha256,
    };
    let path = hook_runtime(&identity, &request.guard_home)
        .ok_or_else(|| "durable_runtime_unavailable".to_owned())?;
    Ok(serde_json::json!({"path": path}))
}

/// The validated native runtime a copy is made from.
pub(super) struct Identity<'a> {
    pub(super) path: &'a Path,
    pub(super) size: u64,
    pub(super) sha256: &'a str,
}

/// The file metadata a verified copy had when its digest matched.
type Witness = (String, u64, Vec<i64>);

fn verified() -> &'static Mutex<HashMap<PathBuf, Witness>> {
    static VERIFIED: OnceLock<Mutex<HashMap<PathBuf, Witness>>> = OnceLock::new();
    VERIFIED.get_or_init(|| Mutex::new(HashMap::new()))
}

fn is_digest(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

/// Where the copy of `identity` lives under `guard_home`.
fn copy_path(identity: &Identity<'_>, guard_home: &Path) -> Option<PathBuf> {
    let name = identity.path.file_name()?;
    Some(guard_home.join(DIRECTORY).join(identity.sha256).join(name))
}

/// The verified durable copy of `identity` when one is already published.
/// Writes nothing, so a health check can ask.
pub(super) fn published_runtime(identity: &Identity<'_>, guard_home: &Path) -> Option<PathBuf> {
    if !is_digest(identity.sha256) {
        return None;
    }
    copy_path(identity, guard_home).filter(|copy| trusted(copy, identity))
}

/// The verified durable copy of `identity`, publishing it when absent.
pub(super) fn hook_runtime(identity: &Identity<'_>, guard_home: &Path) -> Option<PathBuf> {
    if !is_digest(identity.sha256) {
        return None;
    }
    let target = copy_path(identity, guard_home)?;
    let parent = target.parent()?;
    // Validate the directory chain even on a cache hit. A valid copy
    // reached through a redirected directory cannot be pinned safely.
    private_directory(guard_home).ok()?;
    private_directory(parent.parent()?).ok()?;
    private_directory(parent).ok()?;
    if trusted(&target, identity) {
        return Some(target);
    }
    let published = publish(identity, &target, parent);
    match published {
        Ok(()) if trusted(&target, identity) => Some(target),
        _ => None,
    }
}

fn trusted(path: &Path, identity: &Identity<'_>) -> bool {
    let Ok(metadata) = fs::symlink_metadata(path) else {
        return false;
    };
    if !metadata.file_type().is_file() || metadata.len() != identity.size {
        return false;
    }
    if !owner_executable(&metadata) {
        return false;
    }
    let witness = (
        identity.sha256.to_owned(),
        metadata.len(),
        stamps(&metadata),
    );
    if let Ok(known) = verified().lock() {
        if known.get(path) == Some(&witness) {
            return true;
        }
    }
    let matches = file_sha256(path).is_ok_and(|digest| digest == identity.sha256);
    if matches {
        if let Ok(mut known) = verified().lock() {
            known.insert(path.to_path_buf(), witness);
        }
    }
    matches
}

#[cfg(unix)]
fn owner_executable(metadata: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    let mode = metadata.mode() & 0o7777;
    metadata.uid() == nix::unistd::getuid().as_raw() && mode & 0o022 == 0 && mode & 0o100 != 0
}

#[cfg(windows)]
fn owner_executable(_metadata: &fs::Metadata) -> bool {
    true
}

#[cfg(unix)]
fn stamps(metadata: &fs::Metadata) -> Vec<i64> {
    use std::os::unix::fs::MetadataExt;
    let nanos =
        |seconds: i64, nanos: i64| seconds.saturating_mul(1_000_000_000).saturating_add(nanos);
    vec![
        nanos(metadata.mtime(), metadata.mtime_nsec()),
        nanos(metadata.ctime(), metadata.ctime_nsec()),
        i64::try_from(metadata.ino()).unwrap_or(-1),
        i64::try_from(metadata.dev()).unwrap_or(-1),
    ]
}

#[cfg(windows)]
fn stamps(metadata: &fs::Metadata) -> Vec<i64> {
    use std::os::windows::fs::MetadataExt;
    vec![
        i64::try_from(metadata.last_write_time()).unwrap_or(-1),
        i64::try_from(metadata.creation_time()).unwrap_or(-1),
    ]
}

/// `_ensure_private_directory`: create it owner-only, refuse a link, a
/// non-directory or another owner, and drop group and world write.
fn private_directory(path: &Path) -> io::Result<()> {
    create_private(path)?;
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(io::Error::other(format!(
            "durable native runtime directory is not a regular directory: {}",
            path.display()
        )));
    }
    restrict_directory(path, &metadata)
}

#[cfg(unix)]
fn create_private(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
}

#[cfg(windows)]
fn create_private(path: &Path) -> io::Result<()> {
    fs::DirBuilder::new().recursive(true).create(path)
}

#[cfg(unix)]
fn restrict_directory(path: &Path, metadata: &fs::Metadata) -> io::Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    if metadata.uid() != nix::unistd::getuid().as_raw() {
        return Err(io::Error::other(format!(
            "durable native runtime directory has an unexpected owner: {}",
            path.display()
        )));
    }
    let mode = metadata.mode() & 0o7777;
    if mode & 0o022 != 0 {
        fs::set_permissions(path, fs::Permissions::from_mode(mode & !0o022))?;
    }
    Ok(())
}

#[cfg(windows)]
fn restrict_directory(_path: &Path, _metadata: &fs::Metadata) -> io::Result<()> {
    Ok(())
}

/// Copy the runtime through a temporary file beside `target`, checking that
/// the bytes copied hash to the identity, then replace the target.
fn publish(identity: &Identity<'_>, target: &Path, parent: &Path) -> io::Result<()> {
    let name = target
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    let mut temporary = tempfile::Builder::new()
        .prefix(&format!(".{name}."))
        .suffix(".tmp")
        .tempfile_in(parent)?;
    let mut source = File::open(identity.path)?;
    let mut digest = Sha256::new();
    let mut size: u64 = 0;
    let mut chunk = vec![0u8; CHUNK_BYTES];
    loop {
        let read = source.read(&mut chunk)?;
        if read == 0 {
            break;
        }
        digest.update(&chunk[..read]);
        size += read as u64;
        temporary.write_all(&chunk[..read])?;
    }
    temporary.flush()?;
    temporary.as_file().sync_all()?;
    if size != identity.size || hex::encode(digest.finalize()) != identity.sha256 {
        return Err(io::Error::other(
            "bundled native runtime changed while it was copied",
        ));
    }
    owner_only_executable(temporary.path())?;
    temporary.persist(target).map_err(|error| error.error)?;
    sync_directory(parent)
}

#[cfg(unix)]
fn owner_only_executable(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
}

#[cfg(windows)]
fn owner_only_executable(_path: &Path) -> io::Result<()> {
    Ok(())
}

#[cfg(unix)]
fn sync_directory(directory: &Path) -> io::Result<()> {
    File::open(directory)?.sync_all()
}

#[cfg(windows)]
fn sync_directory(_directory: &Path) -> io::Result<()> {
    Ok(())
}

fn file_sha256(path: &Path) -> io::Result<String> {
    let mut file = File::open(path)?;
    let mut digest = Sha256::new();
    let mut chunk = vec![0u8; CHUNK_BYTES];
    loop {
        let read = file.read(&mut chunk)?;
        if read == 0 {
            return Ok(hex::encode(digest.finalize()));
        }
        digest.update(&chunk[..read]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    fn fixture() -> (tempfile::TempDir, PathBuf, Value) {
        let root = tempfile::tempdir().unwrap();
        let source = root.path().join("hol-guard-runtime");
        fs::write(&source, b"runtime").unwrap();
        let request = json!({
            "schema": "durable-runtime-publish.v1",
            "guard_home": root.path().join("guard"),
            "sha256": file_sha256(&source).unwrap(),
            "size": 7
        });
        (root, source, request)
    }

    fn run(source: &Path, request: &Value) -> Option<PathBuf> {
        let reply = publish_request(request.to_string().as_bytes(), source).ok()?;
        Some(PathBuf::from(reply["path"].as_str()?))
    }

    #[test]
    fn verifies_and_reuses_a_copy_until_its_metadata_changes() {
        let (root, source, request) = fixture();
        let path = run(&source, &request).unwrap();
        assert_eq!(
            path,
            root.path()
                .join("guard/native-runtime")
                .join(request["sha256"].as_str().unwrap())
                .join("hol-guard-runtime")
        );
        assert_eq!(fs::read(&path).unwrap(), b"runtime");
        assert!(verified().lock().unwrap().contains_key(&path));
        fs::remove_file(&source).unwrap();
        assert_eq!(run(&source, &request).as_ref(), Some(&path));
        fs::write(&path, b"changed").unwrap();
        assert!(run(&source, &request).is_none());
        fs::write(&source, b"runtime").unwrap();
        assert_eq!(run(&source, &request).as_ref(), Some(&path));
        assert_eq!(fs::read(path).unwrap(), b"runtime");
    }

    #[test]
    fn refuses_unbound_requests_and_changed_bundle_bytes() {
        let (root, source, request) = fixture();
        for (key, value) in [
            ("sha256", json!("A".repeat(64))),
            ("sha256", json!(format!("../{}", "0".repeat(61)))),
            ("sha256", json!("")),
            ("source", json!(source)),
            ("guard_home", json!("relative")),
            ("guard_home", json!(root.path().join("guard/../other"))),
            ("schema", json!("v2")),
            ("size", json!(0)),
        ] {
            let mut invalid = request.clone();
            invalid[key] = value;
            assert!(run(&source, &invalid).is_none());
        }
        let oversized = request.to_string() + &" ".repeat(16384);
        assert!(publish_request(oversized.as_bytes(), &source).is_err());
        assert!(!root.path().join("guard").exists());
        fs::write(&source, b"changed").unwrap();
        assert!(run(&source, &request).is_none());
        let dir = root
            .path()
            .join("guard/native-runtime")
            .join(request["sha256"].as_str().unwrap());
        assert_eq!(fs::read_dir(dir).unwrap().count(), 0);
    }

    #[cfg(unix)]
    #[test]
    fn replaces_links_and_unsafe_modes_but_never_follows_a_linked_directory() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let (root, source, request) = fixture();
        let path = run(&source, &request).unwrap();
        fs::remove_file(&path).unwrap();
        symlink(&source, &path).unwrap();
        assert_eq!(run(&source, &request).as_ref(), Some(&path));
        assert!(fs::symlink_metadata(&path).unwrap().is_file());
        for mode in [0o775, 0o600] {
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
            assert_eq!(run(&source, &request).as_ref(), Some(&path));
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o700
            );
        }
        let dir = root.path().join("guard/native-runtime");
        let moved = root.path().join("elsewhere");
        fs::rename(&dir, &moved).unwrap();
        symlink(moved, dir).unwrap();
        assert!(run(&source, &request).is_none());
    }
}
