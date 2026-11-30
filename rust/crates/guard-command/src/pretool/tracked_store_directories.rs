//! The directories the tracked-file proof reads as credential stores.
//!
//! `.aws`, `.ssh`, `.config` and the rest hold a tool's login when they sit in
//! the home directory, so a file below one is not read as a fixture, however
//! clean it looks.
//!
//! A project also keeps its own tool settings in a `.config` folder of the
//! checkout: cargo-nextest reads `.config/nextest.toml` and dotnet reads
//! `.config/dotnet-tools.json`. Reading that folder as a store sent every
//! recursive search of the folder holding it to review, while the same file in
//! any other hidden folder of the checkout passed.
//!
//! A `.config` folder inside a repository holds project settings when:
//! - the repository sits strictly below the home directory, so a dotfiles
//!   checkout of home itself, or one above it, keeps the store reading;
//! - the file sits directly in the folder, since a subfolder such as
//!   `.config/gh/` is where a tool keeps its login, and is not hidden;
//! - nothing above the folder is a credential store;
//! - the file is not named the way a tool writes its own login or settings
//!   (`config.yaml`, `hosts.yml`, `credentials.json`).
//!
//! The file still has to be tracked, small and free of credential-shaped
//! values; this only stops the folder name from refusing it on sight.
use std::path::{Component, Path};

const STORE_DIRECTORIES: &[&str] = &[
    ".aws", ".ssh", ".gnupg", ".kube", ".docker", ".azure", ".gcloud", ".config", ".npm",
];

const PROJECT_CONFIG_FOLDER: &str = ".config";

/// Whether any component of `directory` names a credential store. A name that
/// is not valid UTF-8 cannot be screened and counts as one.
pub(super) fn store_part(directory: &Path) -> bool {
    directory.components().any(|part| {
        part.as_os_str()
            .to_str()
            .is_none_or(|part| STORE_DIRECTORIES.contains(&part.to_ascii_lowercase().as_str()))
    })
}

/// Whether `relative`, a tracked file's path below `repository`, sits in a
/// credential store.
pub(super) fn file_in_store(repository: &Path, relative: &Path) -> bool {
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .filter(|home| !home.is_empty());
    file_in_store_below(repository, relative, home.as_deref().map(Path::new))
}

/// [`file_in_store`] with the home directory given, `None` when it is unknown.
fn file_in_store_below(repository: &Path, relative: &Path, home: Option<&Path>) -> bool {
    let Some(parent) = relative.parent() else {
        return false;
    };
    if guard_secure_fs::credential_directory_path(parent) {
        return true;
    }
    store_part(parent) && !project_config_file(repository, relative, home)
}

/// Whether `relative` is a project settings file in the checkout's own
/// `.config` folder, per the module notes.
fn project_config_file(repository: &Path, relative: &Path, home: Option<&Path>) -> bool {
    let Some(names) = relative
        .components()
        .map(|part| match part {
            Component::Normal(name) => name.to_str().map(str::to_ascii_lowercase),
            _ => None,
        })
        .collect::<Option<Vec<_>>>()
    else {
        return false;
    };
    let Some((name, parents)) = names.split_last() else {
        return false;
    };
    // The file sits directly in the folder, the one store name on the way.
    // A subfolder such as `.config/gh/` or `.config/hcloud/` is where a tool
    // keeps its login, and a hidden name is some tool's private file.
    let Some((folder, above)) = parents.split_last() else {
        return false;
    };
    folder == PROJECT_CONFIG_FOLDER
        && !above
            .iter()
            .any(|part| STORE_DIRECTORIES.contains(&part.as_str()))
        && !name.starts_with('.')
        && !guard_secure_fs::credential_store_names::names_hold_credential_store(&names)
        && !guard_secure_fs::credential_store_names::secret_bearing_file_name(name)
        && home.is_some_and(|home| below_home(repository, home))
}

/// Whether `repository` is strictly below `home`, as either spells it.
fn below_home(repository: &Path, home: &Path) -> bool {
    let strictly_below = |home: &Path| {
        repository
            .strip_prefix(home)
            .is_ok_and(|below| below != Path::new(""))
    };
    strictly_below(home) || std::fs::canonicalize(home).is_ok_and(|home| strictly_below(&home))
}

#[cfg(test)]
#[path = "tracked_store_directories_tests.rs"]
mod tests;
