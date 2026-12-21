//! Index entries with the blob each one records, and the proof that a file in
//! the working tree still holds the bytes its repository committed.
//!
//! A file whose bytes are the blob its index entry names is already readable
//! through the repository's object store, under `.git`, by anything that can
//! read that folder. Withholding such a file from a sandboxed command hides
//! nothing the command cannot reach another way, and only breaks ordinary
//! work: `git add -u` and a reader handed `git ls-files` both open every
//! tracked file. A file changed since it was staged may hold something the
//! object store does not, so it is never proven.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use sha1::{Digest, Sha1};

/// The largest file whose bytes one proof hashes.
const MAX_FILE_BYTES: u64 = 1024 * 1024;
/// Bytes one [`CommittedBlobs`] may hash across all of its proofs.
const MAX_TOTAL_BYTES: u64 = 8 * 1024 * 1024;

/// A SHA-1 object id.
pub(super) type ObjectId = [u8; 20];

/// Entry paths and blob ids of a version 2, 3 or 4 index. Anything else is
/// unproven. An index of a SHA-256 repository lays its entries out
/// differently, so its ids never match a SHA-1 hash and nothing is proven.
pub(super) fn parse_entries(bytes: &[u8]) -> Option<Vec<(Vec<u8>, ObjectId)>> {
    if bytes.get(..4)? != b"DIRC" {
        return None;
    }
    let version = super::be32(bytes, 4)?;
    let count = super::be32(bytes, 8)? as usize;
    if !(2..=4).contains(&version) || count > bytes.len() {
        return None;
    }
    let mut entries = Vec::with_capacity(count);
    let mut at = 12_usize;
    let mut previous: Vec<u8> = Vec::new();
    for _ in 0..count {
        let id: ObjectId = bytes.get(at + 40..at + 60)?.try_into().ok()?;
        let flags = u16::from_be_bytes(bytes.get(at + 60..at + 62)?.try_into().ok()?);
        let mut fixed = 62;
        if version >= 3 && flags & 0x4000 != 0 {
            fixed += 2;
        }
        let name_at = at + fixed;
        if version == 4 {
            let mut strip = 0_usize;
            let mut cursor = name_at;
            loop {
                let byte = *bytes.get(cursor)?;
                cursor += 1;
                strip = (strip << 7) | usize::from(byte & 0x7f);
                if byte & 0x80 == 0 {
                    break;
                }
                strip = strip.checked_add(1)?;
            }
            let end = cursor + bytes.get(cursor..)?.iter().position(|byte| *byte == 0)?;
            previous.truncate(previous.len().checked_sub(strip)?);
            previous.extend_from_slice(&bytes[cursor..end]);
            entries.push((previous.clone(), id));
            at = end + 1;
        } else {
            let end = name_at + bytes.get(name_at..)?.iter().position(|byte| *byte == 0)?;
            entries.push((bytes[name_at..end].to_vec(), id));
            at += (fixed + (end - name_at) + 8) & !7;
        }
    }
    Some(entries)
}

/// The id Git gives a blob holding `bytes`.
fn blob_id(bytes: &[u8]) -> ObjectId {
    let mut hasher = Sha1::new();
    hasher.update(format!("blob {}\0", bytes.len()).as_bytes());
    hasher.update(bytes);
    hasher.finalize().into()
}

/// Proofs that files hold the bytes their repository committed, sharing one
/// parsed index per repository and one hashing budget.
#[derive(Default)]
pub(crate) struct CommittedBlobs {
    indexes: HashMap<PathBuf, Option<HashMap<Vec<u8>, ObjectId>>>,
    spent: u64,
}

impl CommittedBlobs {
    /// Whether regular file `path` is listed in the index of the nearest
    /// repository above it and holds exactly the blob that entry records.
    /// A link, a file past the budget, or one whose bytes differ is unproven.
    pub(crate) fn unchanged(&mut self, path: &Path) -> bool {
        let Ok(metadata) = std::fs::symlink_metadata(path) else {
            return false;
        };
        if !metadata.is_file() || metadata.len() > MAX_FILE_BYTES {
            return false;
        }
        let Some(repository) = path
            .ancestors()
            .skip(1)
            .take(super::MAX_ANCESTORS)
            .find(|directory| std::fs::symlink_metadata(directory.join(".git")).is_ok())
        else {
            return false;
        };
        let Some(rendered) = path.strip_prefix(repository).ok().and_then(|relative| {
            relative
                .components()
                .map(|part| part.as_os_str().to_str())
                .collect::<Option<Vec<_>>>()
                .map(|parts| parts.join("/").into_bytes())
        }) else {
            return false;
        };
        let Some(id) = self
            .indexes
            .entry(repository.to_path_buf())
            .or_insert_with(|| {
                super::read_index_bytes(repository)
                    .and_then(|bytes| parse_entries(&bytes))
                    .map(|entries| entries.into_iter().collect())
            })
            .as_ref()
            .and_then(|entries| entries.get(&rendered).copied())
        else {
            return false;
        };
        self.spent = self.spent.saturating_add(metadata.len());
        if self.spent > MAX_TOTAL_BYTES {
            return false;
        }
        // A file that changed size after its length was checked is not the
        // file the budget allowed.
        super::super::regular_file::read_regular(path)
            .is_ok_and(|bytes| bytes.len() as u64 == metadata.len() && blob_id(&bytes) == id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_blob_id_is_the_one_git_gives() {
        // `printf 'hello\n' | git hash-object --stdin`
        let id = blob_id(b"hello\n");
        let hex: String = id.iter().map(|byte| format!("{byte:02x}")).collect();
        assert_eq!(hex, "ce013625030ba8dba906f756967f9e9ca394464a");
    }
}
