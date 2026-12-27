//! The chain that ties each audit record to the one before it (GSB-T150,
//! GSB-T156).
//!
//! Every record carries `seq`, `prev` and `mac`. `mac` is HMAC-SHA256, under
//! a key the resident keeps in the custody directory, over the record's
//! other fields as the broker wrote them. `prev` is the `mac` of the record
//! before it, across a rotation and a restart, so an edited, removed or
//! reordered record breaks the chain where it happened. The oldest record
//! kept anchors the chain: what rotated away before it cannot be checked.
//!
//! The key never leaves the custody directory. Anyone who can read it can
//! forge records, which is why the directory is owner-only, like the box
//! authority's key beside it.

use std::io::BufRead;
use std::path::Path;

use hmac::{Hmac, Mac};
use serde::Serialize;
use serde_json::{Map, Value};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::custody::{custody_directory, replace};
use crate::gate::read_private_bytes;

pub const KEY_FILE: &str = "audit-key";
const KEY_BYTES: usize = 32;
/// The `prev` of the first record a new chain writes.
pub const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";
/// The previous log first, so records read in the order they were written.
pub const AUDIT_FILES: [&str; 2] = [
    crate::audit_log::PREVIOUS_FILE,
    crate::audit_log::AUDIT_FILE,
];

/// The chain key under `directory`, created when it is missing. A key that
/// is present but unreadable or the wrong size is an error, never replaced:
/// a new key would make every earlier record fail verification.
pub(crate) fn load_or_create_key(directory: &Path) -> std::io::Result<Zeroizing<Vec<u8>>> {
    let path = directory.join(KEY_FILE);
    if std::fs::symlink_metadata(&path).is_ok() {
        return read_key(directory).ok_or_else(|| std::io::ErrorKind::InvalidData.into());
    }
    let mut key = Zeroizing::new(vec![0u8; KEY_BYTES]);
    getrandom::fill(&mut key).map_err(|_| std::io::Error::other("no randomness"))?;
    replace(&path, &key)?;
    Ok(key)
}

fn read_key(directory: &Path) -> Option<Zeroizing<Vec<u8>>> {
    let key = Zeroizing::new(read_private_bytes(&directory.join(KEY_FILE), 64)?);
    (key.len() == KEY_BYTES).then_some(key)
}

fn tag(key: &[u8], line: &Map<String, Value>) -> Option<Hmac<Sha256>> {
    let body = serde_json::to_vec(line).ok()?;
    let mut mac = Hmac::<Sha256>::new_from_slice(key).ok()?;
    mac.update(&body);
    Some(mac)
}

/// Add `seq` and `prev` to `line`, then its `mac`; the `mac`, which the
/// next record names as its `prev`.
pub(crate) fn seal(
    key: &[u8],
    line: &mut Map<String, Value>,
    seq: u64,
    prev: &str,
) -> Option<String> {
    line.insert("seq".to_owned(), seq.into());
    line.insert("prev".to_owned(), prev.into());
    let mac = hex::encode(tag(key, line)?.finalize().into_bytes());
    line.insert("mac".to_owned(), mac.clone().into());
    Some(mac)
}

/// Where the chain broke, and why.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Break {
    pub file: &'static str,
    pub line: u64,
    /// `unreadable`, `mac`, `link`, `sequence`, or `key` when chained
    /// records remain and their key is gone.
    pub reason: &'static str,
}

/// What a verification found.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Verified {
    /// Records whose `mac` and link both held.
    pub records: u64,
    /// Records an older version wrote before the chain began. They are
    /// skipped, and age out with the next rotations.
    pub unchained: u64,
    pub first_seq: Option<u64>,
    pub last_seq: Option<u64>,
    pub broken: Option<Break>,
}

/// Whether the last whole record in the log at `path` is this home's: one its
/// key sealed, or, while there is no previous log to lose, one from before the
/// chain. An empty log has none to doubt. A line a crash cut short has no line
/// end, and is passed over.
pub(crate) fn ends_with_own_record(key: &[u8], path: &Path, cap: u64) -> bool {
    let Some(bytes) = read_private_bytes(path, cap) else {
        return false;
    };
    let whole = bytes
        .iter()
        .rposition(|byte| *byte == b'\n')
        .map_or(&bytes[..0], |end| &bytes[..end]);
    match whole.rsplit(|byte| *byte == b'\n').next() {
        None | Some([]) => bytes.is_empty(),
        Some(line) => match check(key, line, None) {
            Ok(Some(_)) => true,
            Ok(None) => {
                let previous = path.with_file_name(crate::audit_log::PREVIOUS_FILE);
                std::fs::symlink_metadata(previous).is_err()
            }
            Err(_) => false,
        },
    }
}

/// The chain's last `seq` and `mac`, from the newest of `logs` that holds a
/// chained record; `None` when there is none, so a new chain starts.
pub(crate) fn tail(directory: &Path, logs: &[&str], cap: u64) -> Option<(u64, String)> {
    logs.iter().rev().find_map(|name| {
        let bytes = read_private_bytes(&directory.join(name), cap)?;
        bytes
            .as_slice()
            .lines()
            .map_while(Result::ok)
            .filter_map(|line| {
                let record: Map<String, Value> = serde_json::from_str(&line).ok()?;
                Some((
                    record.get("seq")?.as_u64()?,
                    record.get("mac")?.as_str()?.to_owned(),
                ))
            })
            .last()
    })
}

/// Every record the logs under `guard_home` keep, oldest first. A log that
/// is missing, linked, shared or over `cap` reads as no records.
pub fn records(guard_home: &Path, cap: u64) -> Vec<Map<String, Value>> {
    let directory = custody_directory(guard_home);
    AUDIT_FILES
        .iter()
        .filter_map(|name| read_private_bytes(&directory.join(name), cap))
        .flat_map(|bytes| {
            bytes
                .split(|byte| *byte == b'\n')
                .filter_map(|line| serde_json::from_slice(line).ok())
                .collect::<Vec<_>>()
        })
        .collect()
}

/// [`records`], read again when the current log was rotated away while the
/// logs were being read, so a batch that moved from the current log to the
/// previous one between the two reads is not missed. After a few tries the
/// last read stands.
pub fn records_across_rotation(guard_home: &Path, cap: u64) -> Vec<Map<String, Value>> {
    let current = custody_directory(guard_home).join(crate::audit_log::AUDIT_FILE);
    let mut read = Vec::new();
    for _ in 0..3 {
        let before = identity(&current);
        read = records(guard_home, cap);
        if identity(&current) == before {
            break;
        }
    }
    read
}

/// Which file `path` is, so a replaced file reads as another one: its
/// creation time everywhere the platform keeps one, with its device and inode
/// on Unix and its volume and file ID on Windows.
fn identity(path: &Path) -> Option<(Option<std::time::SystemTime>, String)> {
    let metadata = std::fs::symlink_metadata(path).ok()?;
    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::MetadataExt;
        format!("{}-{}", metadata.dev(), metadata.ino())
    };
    #[cfg(windows)]
    let file = guard_runtime_windows_process::regular_file_id(path, false)
        .ok()?
        .0
        .to_hex();
    Some((metadata.created().ok(), file))
}

/// Check every record the logs under `guard_home` keep. `None` when there
/// is no key and no log holds a chained record, so nothing was chained; a
/// chained record, or a log that cannot be read, without its key is a break.
pub fn verify(guard_home: &Path, cap: u64) -> Option<Verified> {
    let directory = custody_directory(guard_home);
    let Some(key) = read_key(&directory) else {
        return keyless(&directory, cap);
    };
    let mut verified = Verified::default();
    let mut last: Option<(u64, String)> = None;
    for name in AUDIT_FILES {
        let path = directory.join(name);
        if std::fs::symlink_metadata(&path).is_err() {
            continue;
        }
        let Some(bytes) = read_private_bytes(&path, cap) else {
            verified.broken = Some(Break {
                file: name,
                line: 0,
                reason: "unreadable",
            });
            return Some(verified);
        };
        for (index, line) in bytes.split(|byte| *byte == b'\n').enumerate() {
            if line.is_empty() {
                continue;
            }
            let at = Break {
                file: name,
                line: index as u64 + 1,
                reason: "unreadable",
            };
            match check(&key, line, last.as_ref()) {
                Ok(Some(link)) => {
                    verified.first_seq.get_or_insert(link.0);
                    verified.last_seq = Some(link.0);
                    verified.records += 1;
                    last = Some(link);
                }
                Ok(None) if last.is_none() => verified.unchained += 1,
                Ok(None) => {
                    verified.broken = Some(Break {
                        reason: "link",
                        ..at
                    });
                    return Some(verified);
                }
                Err(reason) => {
                    verified.broken = Some(Break { reason, ..at });
                    return Some(verified);
                }
            }
        }
    }
    Some(verified)
}

/// The logs checked with no key: the first that holds a chained record, a
/// line that is not a record, or that may exist but cannot be read, breaks
/// the chain. Only a log that is plainly absent is skipped.
fn keyless(directory: &Path, cap: u64) -> Option<Verified> {
    let (file, reason) = AUDIT_FILES.iter().find_map(|name| {
        let path = directory.join(name);
        match std::fs::symlink_metadata(&path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return None,
            Err(_) => return Some((*name, "unreadable")),
            Ok(_) => {}
        }
        let Some(bytes) = read_private_bytes(&path, cap) else {
            return Some((*name, "unreadable"));
        };
        bytes
            .split(|byte| *byte == b'\n')
            .filter(|line| !line.is_empty())
            .find_map(
                |line| match serde_json::from_slice::<Map<String, Value>>(line) {
                    Err(_) => Some((*name, "unreadable")),
                    Ok(record) => chained(&record).then_some((*name, "key")),
                },
            )
    })?;
    Some(Verified {
        broken: Some(Break {
            file,
            line: 0,
            reason,
        }),
        ..Verified::default()
    })
}

/// Whether a record carries any chain field. A record written before the
/// chain has none of them.
fn chained(record: &Map<String, Value>) -> bool {
    ["mac", "seq", "prev"]
        .iter()
        .any(|field| record.contains_key(*field))
}

/// One record: its `seq` and `mac` when it is chained and holds, `None`
/// when it carries no chain at all.
fn check(
    key: &[u8],
    line: &[u8],
    last: Option<&(u64, String)>,
) -> Result<Option<(u64, String)>, &'static str> {
    let mut record: Map<String, Value> = serde_json::from_slice(line).map_err(|_| "unreadable")?;
    let Some(mac) = record.remove("mac") else {
        // A record that keeps `seq` or `prev` but lost its `mac` was cut, not
        // written before the chain.
        return if chained(&record) {
            Err("unreadable")
        } else {
            Ok(None)
        };
    };
    let mac = mac
        .as_str()
        .and_then(|text| hex::decode(text).ok())
        .ok_or("unreadable")?;
    let seq = record
        .get("seq")
        .and_then(Value::as_u64)
        .ok_or("unreadable")?;
    let prev = record
        .get("prev")
        .and_then(Value::as_str)
        .ok_or("unreadable")?
        .to_owned();
    tag(key, &record)
        .ok_or("unreadable")?
        .verify_slice(&mac)
        .map_err(|_| "mac")?;
    if let Some((last_seq, last_mac)) = last {
        if prev != *last_mac {
            return Err("link");
        }
        if seq != last_seq + 1 {
            return Err("sequence");
        }
    }
    Ok(Some((seq, hex::encode(mac))))
}

#[cfg(test)]
#[path = "audit_chain_tests.rs"]
mod tests;
