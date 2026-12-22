//! Seal executable images only after making every namespace mount noexec.
use super::mapping_copy::{identity, seal};
use super::mapping_records::validate;
use super::mounts::{targets, BIND, NODEV, NOEXEC, NOSUID, READONLY, REMOUNT};
use super::plan::{Plan, Result};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

const STORE: &str = "/guard-approved-mappings";

/// The failing step and the system's reason, never a path, so a refused mount names its cause.
fn mount(step: &str, source: Option<&Path>, target: &Path, flags: u64) -> Result<()> {
    nix::mount::mount(
        source,
        target,
        None::<&str>,
        nix::mount::MsFlags::from_bits_retain(flags),
        None::<&str>,
    )
    .map_err(|errno| {
        let message = format!("Linux executable mapping mount failed ({step}: {errno}).");
        // The launch process reports this once and exits, so the leak is bounded.
        let leaked: &'static str = Box::leak(message.into_boxed_str());
        leaked
    })
}

fn flags(path: &Path) -> Result<u64> {
    nix::sys::statvfs::statvfs(path)
        .map(|v| v.flags().bits())
        .map_err(|_| "Linux mount could not be verified.")
}

/// The refused remount as a sentence with no path in it: the mount's own options and file system
/// type from the snapshot, and the flags asked for and reported, so a log shows which lock failed.
fn describe_refusal(
    raw: &[u8],
    refused: &str,
    (index, count): (usize, usize),
    target: &Path,
    first: u64,
    reported: u64,
    retried: u64,
) -> &'static str {
    let line = String::from_utf8_lossy(raw)
        .lines()
        .filter(|line| {
            line.split_whitespace()
                .nth(4)
                .is_some_and(|field| Path::new(field) == target)
        })
        .next_back()
        .map(|line| {
            let fields: Vec<_> = line.split_whitespace().collect();
            let kind = fields
                .iter()
                .position(|field| *field == "-")
                .and_then(|at| fields.get(at + 1))
                .copied()
                .unwrap_or("?");
            let kind: String = kind.chars().filter(|c| c.is_ascii_alphanumeric()).collect();
            let options: String = fields
                .get(5)
                .copied()
                .unwrap_or("?")
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || *c == ',')
                .collect();
            format!("type {kind}, options {options}")
        })
        .unwrap_or_else(|| "mount not found in the snapshot".to_owned());
    let message = format!(
        "{refused} After a retry, on mount {index} of {count}: {line}; \
         asked {first:#x}, reported {reported:#x}, retried {retried:#x}."
    );
    Box::leak(message.into_boxed_str())
}

/// The mount flags that keep what a mount reports now (statvfs bits) and add nosuid and noexec.
fn retry_flags(reported: u64) -> u64 {
    const SHARED: u64 = READONLY | NODEV | 1024 | 2048;
    const STRICT_ATIME: u64 = 1 << 24;
    const RELATIME: u64 = 1 << 21;
    let atime = if reported & 1024 != 0 {
        0
    } else if reported & 4096 != 0 {
        RELATIME
    } else {
        STRICT_ATIME
    };
    NOSUID | NOEXEC | (reported & SHARED) | atime
}

pub(super) fn enforce(plan: &Plan) -> Result<BTreeMap<PathBuf, (u64, u64)>> {
    let approved: BTreeSet<_> = plan
        .read_files
        .iter()
        .chain(&plan.executables)
        .cloned()
        .collect();
    let records = validate(&plan.mapping_records, &approved)?;
    // Disable same-UID inspection before private executable copies are created.
    nix::sys::prctl::set_dumpable(false)
        .map_err(|_| "Linux setup process inspection could not be disabled.")?;
    if nix::sys::prctl::get_dumpable()
        .map_err(|_| "Linux setup process inspection could not be disabled.")?
    {
        return Err("Linux setup process inspection could not be disabled.");
    }
    let mut raw = Vec::new();
    fs::File::open("/proc/self/mountinfo")
        .map_err(|_| "Namespace mount snapshot unavailable.")?
        .take(8 * 1024 * 1024 + 1)
        .read_to_end(&mut raw)
        .map_err(|_| "Namespace mount snapshot unavailable.")?;
    let mounts = targets(&raw)?;
    let store = Path::new(STORE);
    if !mounts.iter().any(|(p, _)| p == store)
        || !store.is_dir()
        || fs::read_dir(store)
            .map_err(|_| "The private Linux mapping store is unavailable.")?
            .next()
            .is_some()
    {
        return Err("The private Linux mapping store is unavailable.");
    }
    fs::set_permissions(store, fs::Permissions::from_mode(0o700))
        .map_err(|_| "The private Linux mapping store is unavailable.")?;
    let count = mounts.len();
    for (index, (target, inherited)) in mounts.into_iter().enumerate() {
        if mount("noexec remount", None, &target, BIND | REMOUNT | inherited).is_err() {
            // A mount the namespace inherited can lock flags the snapshot does not name (a
            // read-only or no-device bit set by a layer above). Retry with exactly the flags the
            // mount reports now, plus the two this step adds. The check below still demands
            // noexec, so a mount that cannot take it stays a failed launch.
            let reported = flags(&target)?;
            let locked = retry_flags(reported);
            mount("noexec remount", None, &target, BIND | REMOUNT | locked).map_err(|refused| {
                let at = (index + 1, count);
                describe_refusal(&raw, refused, at, &target, inherited, reported, locked)
            })?;
        }
        if flags(&target)? & NOEXEC == 0 {
            return Err("Linux noexec mount was not enforced.");
        }
    }
    let mut identities = BTreeMap::new();
    for (index, record) in records.iter().enumerate() {
        let destination = store.join(index.to_string());
        let descriptor = seal(record, &destination)?;
        let sealed = descriptor
            .metadata()
            .map_err(|_| "Linux sealed mapping could not be verified.")?;
        for target in &record.aliases {
            let alias = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(target)
                .map_err(|_| "Executable mapping alias changed.")?;
            if identity(
                &alias
                    .metadata()
                    .map_err(|_| "Executable mapping alias changed.")?,
            )? != record.identity
            {
                return Err("Executable mapping alias changed.");
            }
            drop(alias);
            mount("bind", Some(&destination), target, BIND)?;
            mount(
                "read-only remount",
                None,
                target,
                BIND | REMOUNT | READONLY | NOSUID | NODEV,
            )?;
            let actual =
                fs::metadata(target).map_err(|_| "Linux sealed mapping mount was not enforced.")?;
            if (actual.dev(), actual.ino()) != (sealed.dev(), sealed.ino())
                || flags(target)? & NOEXEC != 0
            {
                return Err("Linux sealed mapping mount was not enforced.");
            }
            identities.insert(target.clone(), (actual.dev(), actual.ino()));
        }
    }
    mount(
        "store remount",
        None,
        store,
        BIND | REMOUNT | READONLY | NOSUID | NODEV | NOEXEC,
    )?;
    if flags(store)? & (READONLY | NOEXEC) != READONLY | NOEXEC {
        return Err("Linux immutable mapping store was not enforced.");
    }
    super::capabilities::drop_all()?;
    Ok(identities)
}

#[cfg(test)]
mod retry_tests {
    use super::*;

    #[test]
    fn a_retry_keeps_the_reported_locks_and_always_adds_nosuid_and_noexec() {
        let flags = retry_flags(READONLY | NODEV | 4096);
        assert_eq!(flags, READONLY | NODEV | NOSUID | NOEXEC | (1 << 21));
        assert_eq!(retry_flags(1024 | NOEXEC), 1024 | NOSUID | NOEXEC);
        assert_eq!(retry_flags(0) & (NOSUID | NOEXEC), NOSUID | NOEXEC);
        assert_eq!(retry_flags(0) & READONLY, 0);
    }
}
