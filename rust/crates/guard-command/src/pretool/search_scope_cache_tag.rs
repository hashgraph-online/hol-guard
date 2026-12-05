//! Cache directories a names-only walk passes over.
//!
//! The Cache Directory Tagging specification marks a directory whose contents
//! a tool can regenerate with a `CACHEDIR.TAG` file that starts with a fixed
//! signature. Cargo writes one at the top of every `target` directory, and uv,
//! pytest, Ruff and mypy write one in the virtual environments and caches they
//! create. A built project easily holds more entries below those directories
//! than the entry budget of a walk, so a names-only listing of the project's
//! root went to review in any checkout that had been built once.
//!
//! Only a walk that proves a listing passes over such a directory. A listing
//! prints names and opens nothing, so a file inside the cache can at most be
//! named; reading it stays behind the file-read proof. A content walk never
//! consults this module and still reaches every file the search would read.

use super::search_scope_listing::Listed;
use std::io::Read;
use std::path::Path;

const TAG_NAME: &str = "CACHEDIR.TAG";
pub(super) const SIGNATURE: &[u8] = b"Signature: 8a477f597d28d172789f06886806bc55";

/// Whether `directory`, whose entries are `listing`, holds a regular
/// `CACHEDIR.TAG` file that starts with the specification's signature. A link
/// named `CACHEDIR.TAG`, or a tag with any other first bytes, does not count.
pub(super) fn tagged_cache_directory(directory: &Path, listing: &[Listed]) -> bool {
    listing
        .iter()
        .any(|entry| entry.name == TAG_NAME && entry.file_type.is_file())
        && starts_with_signature(&directory.join(TAG_NAME))
}

fn starts_with_signature(path: &Path) -> bool {
    let Ok(metadata) = std::fs::symlink_metadata(path) else {
        return false;
    };
    if !metadata.file_type().is_file() {
        return false;
    }
    let mut prefix = [0_u8; SIGNATURE.len()];
    std::fs::File::open(path)
        .and_then(|mut file| file.read_exact(&mut prefix))
        .is_ok()
        && prefix == SIGNATURE
}

#[cfg(test)]
#[path = "search_scope_cache_tag_tests.rs"]
mod tests;
