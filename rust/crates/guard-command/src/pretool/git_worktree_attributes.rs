//! Whether any attribute source a new checkout reads mentions a word:
//! the checked-out tree's `.gitattributes` files, `info/attributes`, the
//! global attributes file and the system one.

use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::Instant;

use super::git_query_with_args;
use super::sources::{expand_config_path, ConfigFacts};

const ATTRIBUTES_LIMIT: u64 = 1024 * 1024;
const MAX_TREE_ATTRIBUTE_FILES: usize = 16;

pub(super) fn mentions_filter(bytes: &[u8]) -> bool {
    bytes
        .windows(6)
        .any(|window| window.eq_ignore_ascii_case(b"filter"))
}

/// A global filter driver only runs for paths whose attributes assign
/// `filter=`. Prove no attribute source of this checkout mentions `filter`:
/// the checked-out tree's `.gitattributes` files, `info/attributes`, and the
/// global attributes file. `None` is doubt and keeps review.
#[allow(clippy::too_many_arguments)]
pub(super) fn attribute_sources_free(
    base: &Command,
    leading: &[String],
    commit: &str,
    common_dir: &Path,
    facts: &ConfigFacts,
    git_home: &Path,
    environment: &guard_contracts::GuardExecutionEnvironmentV1,
    deadline: Instant,
    mentions: &dyn Fn(&[u8]) -> bool,
) -> Option<bool> {
    if facts.attribute_source_override {
        return Some(false);
    }
    // Tree `.gitattributes` files.
    let (status, listing) = git_query_with_args(
        base,
        leading,
        &["ls-tree", "-r", "-z", "--name-only", commit],
        deadline,
        crate::pretool::git_probe::LISTING_LIMIT,
    )?;
    if !status.success() {
        return None;
    }
    let mut seen = 0;
    for path in listing
        .split(|byte| *byte == 0)
        .filter(|path| !path.is_empty())
    {
        let name = path.rsplit(|byte| *byte == b'/').next().unwrap_or(path);
        if name != b".gitattributes" {
            continue;
        }
        seen += 1;
        if seen > MAX_TREE_ATTRIBUTE_FILES {
            return None;
        }
        let object = format!("{commit}:{}", std::str::from_utf8(path).ok()?);
        let (status, content) = git_query_with_args(
            base,
            leading,
            &["cat-file", "blob", &object],
            deadline,
            ATTRIBUTES_LIMIT,
        )?;
        if !status.success() {
            return None;
        }
        if mentions(&content) {
            return Some(false);
        }
    }
    // Repository-wide and user-wide attribute files.
    let global = match facts.attributes_file.as_deref() {
        Some(value) => expand_config_path(value, git_home)?,
        None => match environment.xdg_config_home.as_deref() {
            Some(directory) => Path::new(directory).join("git/attributes"),
            None => git_home.join(".config/git/attributes"),
        },
    };
    // Git also reads the system attributes file.
    let system = super::sources::system_attribute_files(base, leading, deadline)?;
    for file in [common_dir.join("info/attributes"), global]
        .into_iter()
        .chain(system)
    {
        if attributes_file_mentions(&file, mentions)? {
            return Some(false);
        }
    }
    Some(true)
}

fn attributes_file_mentions(path: &Path, mentions: &dyn Fn(&[u8]) -> bool) -> Option<bool> {
    use std::io::Read;
    let metadata = match fs::metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Some(false),
        Err(_) => return None,
    };
    if !metadata.is_file() || metadata.len() > ATTRIBUTES_LIMIT {
        return None;
    }
    let mut bytes = Vec::new();
    crate::pretool::regular_file::open_regular(path)
        .ok()?
        .take(ATTRIBUTES_LIMIT + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    (bytes.len() as u64 <= ATTRIBUTES_LIMIT).then(|| mentions(&bytes))
}
