//! The on-disk record of one contained run.
//!
//! Paths and link targets are kept as hex of their bytes: a file name need
//! not be UTF-8, and the record must give back exactly the name it took.

use serde::{Deserialize, Serialize};

pub const CALL_SCHEMA: &str = "guard-undo-call.v1";

/// One call's record: the prior state of every path it changed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallRecord {
    pub schema: String,
    /// Sortable: creation time in nanoseconds, then a random suffix.
    pub call: String,
    /// Hex of the root's bytes. The root is the writable root the paths are
    /// relative to, as the box saw it.
    pub root: String,
    /// Seconds since the epoch.
    pub created_at: u64,
    /// What made this record: a contained run, or a restore keeping the
    /// state it was about to replace.
    pub origin: Origin,
    /// Set on the records one restore writes, one per root, so undoing that
    /// restore puts every root back together.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    /// Set when the root is Git metadata, where no name marks a rebuildable
    /// cache, so a restore keeps what it replaces there without exclusions.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub metadata: bool,
    /// Set on a snapshot published before its run, which keeps every entry
    /// of the root. Settling replaces it with the record of what the run
    /// changed. It stays restorable, but it is not a list of changes. A
    /// settled record keeps it when the settling walk could not read the
    /// whole root.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub provisional: bool,
    pub entries: Vec<Kept>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Origin {
    Run,
    Restore,
}

/// The prior state of one path, relative to the record's root.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Kept {
    /// Hex of the relative path's bytes, components joined by `/`.
    pub path: String,
    pub prior: Prior,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Prior {
    /// The path did not exist: restore removes it.
    Absent,
    Dir {
        mode: u32,
    },
    /// The bytes live in the call's `blobs/` directory under `blob`.
    File {
        mode: u32,
        len: u64,
        blob: String,
    },
    Link {
        /// Hex of the target's bytes.
        target: String,
    },
}

impl CallRecord {
    pub fn total_bytes(&self) -> u64 {
        self.entries
            .iter()
            .map(|kept| match kept.prior {
                Prior::File { len, .. } => len,
                _ => 0,
            })
            .sum()
    }
}

/// Encodes bytes for a record field.
pub fn encode(bytes: &[u8]) -> String {
    hex::encode(bytes)
}

/// Decodes a record field. `None` for a field that is not hex.
pub fn decode(text: &str) -> Option<Vec<u8>> {
    hex::decode(text).ok()
}

/// Splits a decoded relative path into its components. `None` for a path
/// that is empty, absolute, or names `.` or `..`: such a record could write
/// outside its root, so it is refused.
pub fn components(path: &[u8]) -> Option<Vec<&[u8]>> {
    if path.is_empty() || path.starts_with(b"/") {
        return None;
    }
    let parts: Vec<&[u8]> = path.split(|byte| *byte == b'/').collect();
    let safe = parts
        .iter()
        .all(|part| !part.is_empty() && *part != b"." && *part != b".." && !part.contains(&0));
    safe.then_some(parts)
}

#[cfg(unix)]
pub(crate) fn is_digest(name: &str) -> bool {
    name.len() == 32
        && name
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

pub(crate) fn is_call_id(name: &str) -> bool {
    let Some((nanos, suffix)) = name.split_once('-') else {
        return false;
    };
    nanos.len() == 20
        && nanos.bytes().all(|byte| byte.is_ascii_digit())
        && suffix.len() == 8
        && suffix
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_relative_path_splits_into_its_components() {
        assert_eq!(
            components(b"src/lib.rs"),
            Some(vec![&b"src"[..], b"lib.rs"])
        );
    }

    #[test]
    fn a_path_that_could_leave_its_root_is_refused() {
        for path in [
            &b""[..],
            b"/etc/hosts",
            b"../up",
            b"a/../b",
            b"a//b",
            b"./a",
            b"a/\0",
        ] {
            assert_eq!(components(path), None, "{path:?}");
        }
    }

    #[test]
    fn a_record_round_trips_through_json() {
        let record = CallRecord {
            schema: CALL_SCHEMA.to_owned(),
            call: "00000000000000000001-ab".to_owned(),
            root: encode(b"/work/example"),
            created_at: 1,
            origin: Origin::Run,
            group: None,
            metadata: false,
            provisional: false,
            entries: vec![
                Kept {
                    path: encode(b"notes.txt"),
                    prior: Prior::File {
                        mode: 0o644,
                        len: 3,
                        blob: "0".to_owned(),
                    },
                },
                Kept {
                    path: encode(b"gone"),
                    prior: Prior::Absent,
                },
                Kept {
                    path: encode(b"link"),
                    prior: Prior::Link {
                        target: encode(b"notes.txt"),
                    },
                },
                Kept {
                    path: encode(b"dir"),
                    prior: Prior::Dir { mode: 0o755 },
                },
            ],
        };
        let text = serde_json::to_string(&record).unwrap();
        assert_eq!(serde_json::from_str::<CallRecord>(&text).unwrap(), record);
        assert_eq!(record.total_bytes(), 3);
    }
}
