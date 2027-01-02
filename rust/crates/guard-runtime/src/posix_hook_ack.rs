//! Settle POSIX direct-lane ACKs under the publisher's file lock.

use std::fs::File;
use std::io::{self, Read, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use nix::dir::Dir;
use nix::errno::Errno;
use nix::fcntl::{openat, renameat, OFlag};
use nix::sys::stat::{fstat, mkdirat, Mode};
use nix::unistd::{geteuid, unlinkat, UnlinkatFlags};
use serde::Deserialize;

use crate::policy_store::policy_snapshot_materialize::now_ms;
use crate::policy_store::policy_store_direct_lane::{
    DIRECT_LANE_ACK_DIRECTORY, DIRECT_LANE_ACK_FILE_NAME, DIRECT_LANE_ACK_MAX_BYTES,
    DIRECT_LANE_ACK_SCHEMA,
};

pub(crate) const FEATURE: &str = "native-posix-hook-ack-v1";
pub(crate) const COMMAND: &str = "posix-hook-ack";
const SCHEMA: &str = "posix-hook-ack.v1";
const INVALID_REQUEST: &str = "posix_hook_ack_request_invalid";
const ACK_LEASE_MS: u64 = 45_000;
const ACK_LOCK: &str = ".ack.json.lock";
pub(super) const GENERATION_PREFIX: &str = ".ack.json.";
pub(super) const READINESS_PREFIX: &str = ".workspace-readiness-";
pub(super) const SUFFIX: &str = ".live";
const DIRECTORY: OFlag = OFlag::O_RDONLY
    .union(OFlag::O_DIRECTORY)
    .union(OFlag::O_NOFOLLOW)
    .union(OFlag::O_CLOEXEC);
const FILE: OFlag = OFlag::O_NOFOLLOW
    .union(OFlag::O_NONBLOCK)
    .union(OFlag::O_CLOEXEC);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    schema: String,
    guard_home: PathBuf,
    action: Action,
    target: Option<Target>,
    readiness: Option<Readiness>,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Action {
    Retire,
    Publish,
    Renew,
    ReleaseReadiness,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Readiness {
    publication: String,
    device: u64,
    inode: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Target {
    generation: u64,
    policy_digest: String,
    evidence_consumer: Option<String>,
}

impl Target {
    fn matches(&self, ack: &serde_json::Value) -> bool {
        ack.get("generation").and_then(serde_json::Value::as_u64) == Some(self.generation)
            && ack.get("policy_digest").and_then(serde_json::Value::as_str)
                == Some(self.policy_digest.as_str())
            && match ack.get("evidence_consumer") {
                None | Some(serde_json::Value::Null) => self.evidence_consumer.is_none(),
                Some(serde_json::Value::String(consumer)) => {
                    self.evidence_consumer.as_ref() == Some(consumer)
                }
                Some(_) => false,
            }
    }
}

pub(crate) fn run(mut input: impl Read) -> Result<Vec<u8>, String> {
    let mut request = Vec::new();
    input
        .by_ref()
        .take(16_385)
        .read_to_end(&mut request)
        .map_err(|_| INVALID_REQUEST.to_owned())?;
    if request.len() > 16_384 {
        return Err(INVALID_REQUEST.to_owned());
    }
    let request: Request = serde_json::from_slice(&request)
        .ok()
        .filter(|request: &Request| request.schema == SCHEMA && request.guard_home.is_absolute())
        .ok_or(INVALID_REQUEST)?;
    let answer = match request.action {
        Action::Publish | Action::Renew => {
            let target = request.target.ok_or(INVALID_REQUEST)?;
            let renewable_only = matches!(request.action, Action::Renew);
            match write_ack(&request.guard_home, &target, renewable_only) {
                Ok(Some(expiry)) => {
                    serde_json::json!({"outcome": "written", "lease_expires_at_ms": expiry})
                }
                Ok(None) => serde_json::json!({"outcome": "superseded"}),
                Err(_) => serde_json::json!({"outcome": "unavailable"}),
            }
        }
        Action::Retire => {
            let outcome = match retire(&request.guard_home, request.target.as_ref()) {
                Ok(()) => "ok",
                Err(error) if error.kind() == io::ErrorKind::NotFound => "ok",
                Err(_) => "unavailable",
            };
            serde_json::json!({"outcome": outcome})
        }
        Action::ReleaseReadiness => {
            let readiness = request.readiness.ok_or(INVALID_REQUEST)?;
            let outcome = match release_readiness(&request.guard_home, &readiness) {
                Ok(()) => "ok",
                Err(error) if error.kind() == io::ErrorKind::NotFound => "ok",
                Err(_) => "unavailable",
            };
            serde_json::json!({"outcome": outcome})
        }
    };
    Ok(answer.to_string().into_bytes())
}

#[derive(Clone, Copy)]
pub(super) enum DirectoryUse {
    Existing,
    Generation,
    Readiness,
}

pub(super) fn lock_directory(home: &Path, purpose: DirectoryUse) -> io::Result<(Dir, File)> {
    let home = Dir::open(home, DIRECTORY, Mode::empty())?;
    let initialize_state = matches!(purpose, DirectoryUse::Readiness);
    let initialize_ack = !matches!(purpose, DirectoryUse::Existing);
    let state = open_directory(&home, "native-runtime", initialize_state, initialize_state)?;
    let directory = open_directory(&state, DIRECT_LANE_ACK_DIRECTORY, initialize_ack, true)?;

    let lock = open_file(&directory, ACK_LOCK, OFlag::O_RDWR | OFlag::O_CREAT)?;
    fs2::FileExt::lock_exclusive(&lock)?;
    Ok((directory, lock))
}

fn open_directory(parent: &Dir, name: &str, create: bool, private: bool) -> io::Result<Dir> {
    if create {
        match mkdirat(parent, name, Mode::S_IRWXU) {
            Ok(()) | Err(Errno::EEXIST) => {}
            Err(error) => return Err(error.into()),
        }
    }
    let directory = Dir::openat(parent, name, DIRECTORY, Mode::empty())?;
    if private {
        let metadata = fstat(&directory)?;
        if metadata.st_uid != geteuid().as_raw() || metadata.st_mode & 0o077 != 0 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
    }
    Ok(directory)
}

fn write_ack(home: &Path, target: &Target, renewable_only: bool) -> io::Result<Option<u64>> {
    let (directory, _lock) = lock_directory(home, DirectoryUse::Existing)?;
    if renewable_only && read_ack(&directory)?.is_some_and(|ack| supersedes(&ack, target)) {
        return Ok(None);
    }
    let liveness = format!("{GENERATION_PREFIX}{}{SUFFIX}", target.generation);
    if !held(&directory, &liveness, false)? {
        return Err(io::ErrorKind::NotFound.into());
    }
    let expiry = now_ms()
        .map_err(io::Error::other)?
        .saturating_add(ACK_LEASE_MS);
    let mut ack = serde_json::json!({
        "schema": DIRECT_LANE_ACK_SCHEMA,
        "generation": target.generation,
        "policy_digest": target.policy_digest,
        "lease_expires_at_ms": expiry,
    });
    if let Some(consumer) = &target.evidence_consumer {
        ack["evidence_consumer"] = serde_json::json!(consumer);
    }
    let body = ack.to_string();
    if body.len() as u64 > DIRECT_LANE_ACK_MAX_BYTES {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut nonce = [0; 8];
    getrandom::fill(&mut nonce).map_err(|_| io::ErrorKind::Other)?;
    let temporary = format!(".ack.json.guard-{}.tmp", hex::encode(nonce));
    let mut file = open_file(
        &directory,
        &temporary,
        OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_EXCL,
    )?;
    let result = file.write_all(body.as_bytes()).and_then(|()| {
        renameat(
            &directory,
            temporary.as_str(),
            &directory,
            DIRECT_LANE_ACK_FILE_NAME,
        )
        .map_err(io::Error::from)
    });
    if result.is_err() {
        let _ = remove(&directory, &temporary);
    }
    result?;
    Ok(Some(expiry))
}

fn supersedes(ack: &serde_json::Value, target: &Target) -> bool {
    let Some(written) = ack.get("generation").and_then(serde_json::Value::as_u64) else {
        return false;
    };
    let consumer_bound = target.evidence_consumer.is_some()
        || ack
            .get("evidence_consumer")
            .is_some_and(|value| !value.is_null());
    written > target.generation
        || (written == target.generation && consumer_bound && !target.matches(ack))
}

/// A live publisher needs no CLI replacement. This is only a startup hint.
/// The resident still checks the lease, workspace and policy for each ask.
pub(crate) fn publisher_live(home: &Path) -> bool {
    fn probe(home: &Path) -> io::Result<bool> {
        let home = Dir::open(home, DIRECTORY, Mode::empty())?;
        let state = open_directory(&home, "native-runtime", false, false)?;
        let directory = open_directory(&state, DIRECT_LANE_ACK_DIRECTORY, false, true)?;
        let Some(generation) = read_ack(&directory)?.and_then(|ack| ack["generation"].as_u64())
        else {
            return Ok(false);
        };
        held(
            &directory,
            &format!("{GENERATION_PREFIX}{generation}{SUFFIX}"),
            false,
        )
    }
    probe(home).unwrap_or(false)
}

fn retire(home: &Path, target: Option<&Target>) -> io::Result<()> {
    let (directory, _lock) = lock_directory(home, DirectoryUse::Existing)?;
    let ack = read_ack(&directory)?;
    if let Some(target) = target {
        if ack.as_ref().is_some_and(|ack| target.matches(ack)) {
            remove(&directory, DIRECT_LANE_ACK_FILE_NAME)?;
        }
        return Ok(());
    }
    if let Some(ack) = ack {
        let alive = match ack.get("generation").and_then(serde_json::Value::as_u64) {
            Some(generation) => held(
                &directory,
                &format!("{GENERATION_PREFIX}{generation}{SUFFIX}"),
                false,
            )?,
            None => false,
        };
        if !alive {
            remove(&directory, DIRECT_LANE_ACK_FILE_NAME)?;
        }
    }
    // Use a separate directory stream so the original descriptor stays
    // available for every open and unlink under the publisher lock.
    let mut entries = Dir::openat(&directory, ".", DIRECTORY, Mode::empty())?;
    for entry in entries.iter() {
        let entry = entry?;
        let Ok(name) = entry.file_name().to_str() else {
            continue;
        };
        if let Some(readiness) = lock_kind(name) {
            if !held(&directory, name, readiness)? {
                remove(&directory, name)?;
            }
        }
    }
    Ok(())
}

fn read_ack(directory: &Dir) -> io::Result<Option<serde_json::Value>> {
    let Some(file) = open_existing(directory, DIRECT_LANE_ACK_FILE_NAME, OFlag::O_RDONLY)? else {
        return Ok(None);
    };
    let mut bytes = Vec::new();
    file.take(4097).read_to_end(&mut bytes)?;
    let ack = (bytes.len() <= 4096)
        .then(|| serde_json::from_slice(&bytes).ok())
        .flatten();
    // Keep a malformed record distinct from a missing ACK. It is eligible
    // for abandoned-state cleanup but cannot match an explicit withdrawal.
    Ok(Some(ack.unwrap_or(serde_json::Value::Null)))
}

fn release_readiness(home: &Path, readiness: &Readiness) -> io::Result<()> {
    if !guard_policy_snapshot::WorkspaceReadinessLease::valid_publication(&readiness.publication) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let (directory, _lock) = lock_directory(home, DirectoryUse::Existing)?;
    let name = format!("{READINESS_PREFIX}{}{SUFFIX}", readiness.publication);
    if let Some(file) = open_existing(&directory, &name, OFlag::O_RDONLY)? {
        let metadata = file.metadata()?;
        if metadata.dev() == readiness.device && metadata.ino() == readiness.inode {
            remove(&directory, &name)?;
        }
    }
    Ok(())
}

fn lock_kind(name: &str) -> Option<bool> {
    let label = name.strip_suffix(SUFFIX)?;
    if let Some(generation) = label.strip_prefix(GENERATION_PREFIX) {
        return (!generation.is_empty() && generation.bytes().all(|byte| byte.is_ascii_digit()))
            .then_some(false);
    }
    let publication = label.strip_prefix(READINESS_PREFIX)?;
    guard_policy_snapshot::WorkspaceReadinessLease::valid_publication(publication).then_some(true)
}

pub(super) fn open_file(directory: &Dir, name: &str, access: OFlag) -> io::Result<File> {
    let file = File::from(openat(
        directory,
        name,
        FILE | access,
        Mode::from_bits_truncate(0o600),
    )?);
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.uid() != geteuid().as_raw() || metadata.nlink() != 1 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(file)
}

fn open_existing(directory: &Dir, name: &str, access: OFlag) -> io::Result<Option<File>> {
    match open_file(directory, name, access) {
        Ok(file) => Ok(Some(file)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn held(directory: &Dir, name: &str, readiness: bool) -> io::Result<bool> {
    let Some(file) = open_existing(directory, name, OFlag::O_RDWR)? else {
        return Ok(false);
    };
    let result = if readiness {
        fs2::FileExt::try_lock_shared(&file)
    } else {
        fs2::FileExt::try_lock_exclusive(&file)
    };
    match result {
        Ok(()) => Ok(false),
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(true),
        Err(error) => Err(error),
    }
}

pub(super) fn remove(directory: &Dir, name: &str) -> io::Result<()> {
    match unlinkat(directory, name, UnlinkatFlags::NoRemoveDir) {
        Ok(()) | Err(Errno::ENOENT) => Ok(()),
        Err(error) => Err(error.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::{symlink, DirBuilderExt};

    fn private_home() -> (tempfile::TempDir, PathBuf) {
        let home = tempfile::tempdir().unwrap();
        let directory = home
            .path()
            .join("native-runtime")
            .join(DIRECT_LANE_ACK_DIRECTORY);
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&directory)
            .unwrap();
        (home, directory)
    }

    #[test]
    fn prunes_only_unheld_generation_and_readiness_locks() {
        let (home, directory) = private_home();
        let ack = directory.join(DIRECT_LANE_ACK_FILE_NAME);
        let older = directory.join(".ack.json.4.live");
        let current = directory.join(".ack.json.5.live");
        let readiness = directory.join(format!("{READINESS_PREFIX}{}{SUFFIX}", "a".repeat(32)));
        let unrelated = directory.join(".unrelated.live");
        fs::write(&ack, br#"{"generation":5}"#).unwrap();
        let older_lock = File::create(&older).unwrap();
        let current_lock = File::create(&current).unwrap();
        let readiness_lock = File::create(&readiness).unwrap();
        File::create(&unrelated).unwrap();
        fs2::FileExt::lock_shared(&older_lock).unwrap();
        fs2::FileExt::lock_shared(&current_lock).unwrap();
        fs2::FileExt::lock_exclusive(&readiness_lock).unwrap();

        retire(home.path(), None).unwrap();
        assert!(ack.exists() && older.exists() && current.exists() && readiness.exists());
        drop(current_lock);
        drop(readiness_lock);

        retire(home.path(), None).unwrap();
        assert!(!ack.exists() && !current.exists() && !readiness.exists());
        assert!(older.exists() && unrelated.exists());
    }

    #[test]
    fn refuses_a_redirected_ack_directory() {
        let (home, directory) = private_home();
        let other = tempfile::tempdir().unwrap();
        let other_ack = other.path().join(DIRECT_LANE_ACK_FILE_NAME);
        fs::write(&other_ack, b"{}").unwrap();
        fs::remove_dir(&directory).unwrap();
        symlink(other.path(), directory).unwrap();

        assert!(retire(home.path(), None).is_err());
        assert!(other_ack.exists());
    }

    #[test]
    fn withdraws_only_the_matching_consumer() {
        let (home, directory) = private_home();
        let ack = directory.join(DIRECT_LANE_ACK_FILE_NAME);
        fs::write(
            &ack,
            br#"{"generation":5,"policy_digest":"digest","evidence_consumer":"replacement"}"#,
        )
        .unwrap();
        let mut target = Target {
            generation: 5,
            policy_digest: "digest".to_owned(),
            evidence_consumer: Some("first".to_owned()),
        };

        retire(home.path(), Some(&target)).unwrap();
        assert!(ack.exists());
        target.evidence_consumer = Some("replacement".to_owned());
        retire(home.path(), Some(&target)).unwrap();
        assert!(!ack.exists());
    }

    #[test]
    fn renews_a_live_ack_without_replacing_a_peer() {
        let (home, directory) = private_home();
        let ack = directory.join(DIRECT_LANE_ACK_FILE_NAME);
        let liveness = File::create(directory.join(".ack.json.5.live")).unwrap();
        let target = Target {
            generation: 5,
            policy_digest: "a".repeat(64),
            evidence_consumer: Some("b".repeat(32)),
        };
        assert!(write_ack(home.path(), &target, false).is_err());
        assert!(!ack.exists());
        fs2::FileExt::lock_shared(&liveness).unwrap();
        let expiry = write_ack(home.path(), &target, false).unwrap().unwrap();
        let response: serde_json::Value = serde_json::from_slice(&fs::read(&ack).unwrap()).unwrap();
        assert!(target.matches(&response));
        assert_eq!(response["lease_expires_at_ms"], expiry);
        for peer in [
            br#"{"generation":5,"evidence_consumer":"peer"}"#.as_slice(),
            br#"{"generation":6}"#.as_slice(),
        ] {
            fs::write(&ack, peer).unwrap();
            assert_eq!(write_ack(home.path(), &target, true).unwrap(), None);
            assert_eq!(fs::read(&ack).unwrap(), peer);
        }
    }
}
