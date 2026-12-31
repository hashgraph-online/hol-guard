//! Where a package manager is found on Windows, and how its launch identity
//! is spelled in the portable material.

use std::collections::BTreeMap;
use std::path::Path;

use super::fs::Fs;
use super::windows_paths::{model, native};
use super::{BuildError, Built};

/// The file `requested` launches, found by the same rules as the launch
/// identity (`PATH` entries with `PATHEXT`, never the working directory).
/// `None` when nothing is found or its path cannot be modelled.
pub(super) fn locate(
    fs: &Fs,
    workspace: &str,
    requested: &str,
    search_path: &str,
) -> Built<Option<String>> {
    let Some(cwd) = native(workspace) else {
        return Ok(None);
    };
    let found =
        crate::launch_identity_windows::resolve(requested, Some(search_path), Path::new(&cwd))
            .and_then(|path| path.to_str().and_then(model));
    match found {
        Some(found) => Ok(fs.resolve(&found, true).ok()),
        None => Ok(None),
    }
}

/// Fields that say where a file sits on this host and when it was written, not
/// what it will run. `launch_path` is the spelling `PATH` gave: the resolved
/// path, the script and the interpreter already pin what starts.
pub(super) fn volatile_field(key: &str) -> bool {
    matches!(
        key,
        "file_id" | "creation_time" | "modified_time" | "attributes" | "launch_path"
    )
}

/// The environment with every name in upper case, as Windows compares them.
/// Two spellings of one name with different values have no single meaning.
pub(super) fn folded_environment(
    environment: &BTreeMap<String, String>,
) -> Built<BTreeMap<String, String>> {
    let mut folded = BTreeMap::new();
    for (name, value) in environment {
        if let Some(previous) = folded.insert(name.to_uppercase(), value.clone()) {
            if previous != *value {
                return Err(BuildError::Fatal(
                    "ambiguous environment variable name".to_owned(),
                ));
            }
        }
    }
    Ok(folded)
}
