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
//! A checkout also names the code for a credential feature after it:
//! `secrets_cli/` holds the command-line tool's test vectors, `credentials-sdk/`
//! the client library. Such a folder ends on a word for a program, which a
//! store of credentials never does. It is read as code, not as a store, when:
//! - the repository sits strictly below the home directory;
//! - the folder is not hidden and its last word is on [`PROGRAM_WORDS`];
//! - every other folder on the way is not a credential store.
//!
//! The file still has to be tracked, small and free of credential-shaped
//! values; this only stops the folder name from refusing it on sight.
use std::path::{Component, Path};

const STORE_DIRECTORIES: &[&str] = &[
    ".aws", ".ssh", ".gnupg", ".kube", ".docker", ".azure", ".gcloud", ".config", ".npm",
];

const PROJECT_CONFIG_FOLDER: &str = ".config";

/// Last words of a folder name that hold a program's code. A compound naming a
/// credential feature and ending on one (`secrets_cli`, `credentials-sdk`,
/// `api-tokens-service`) is that feature's code.
const PROGRAM_WORDS: &[&str] = &[
    "cli", "sdk", "lib", "client", "server", "service", "cmd", "tool", "tools", "scanner", "test",
    "tests", "bench", "benches", "plugin", "crate", "pkg", "ui",
];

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
    let home = process_home();
    file_in_store_below(repository, relative, home.as_deref().map(Path::new))
}

/// The home directory the process runs with: `HOME`, else `USERPROFILE`.
pub(super) fn process_home() -> Option<std::ffi::OsString> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .filter(|home| !home.is_empty())
}

/// [`file_in_store`] with the home directory given, `None` when it is unknown.
fn file_in_store_below(repository: &Path, relative: &Path, home: Option<&Path>) -> bool {
    let Some(parent) = relative.parent() else {
        return false;
    };
    if guard_secure_fs::credential_directory_path(parent)
        && !program_folders_only(repository, parent, home)
    {
        return true;
    }
    store_part(parent) && !project_config_file(repository, relative, home)
}

/// Whether every folder of `parent` named for credentials is a program
/// folder, per the module notes.
fn program_folders_only(repository: &Path, parent: &Path, home: Option<&Path>) -> bool {
    home.is_some_and(|home| below_home(repository, home))
        && parent.components().all(|part| match part {
            Component::Normal(name) => name.to_str().is_some_and(|name| {
                !guard_secure_fs::credential_directory_path(Path::new(name)) || program_folder(name)
            }),
            _ => false,
        })
}

/// Whether a folder above `path` is a program folder named for credentials.
/// A committed file there is read for credential-shaped values: shortcuts
/// that pass any committed file by its tracking alone do not apply.
pub(super) fn in_program_folder(path: &Path) -> bool {
    path.ancestors()
        .skip(1)
        .filter_map(|directory| directory.file_name()?.to_str())
        .any(|name| {
            guard_secure_fs::credential_directory_path(Path::new(name)) && program_folder(name)
        })
}

/// A folder whose name is two or more words, not hidden, ending on a program
/// word: `secrets_cli`, `credentials-sdk`.
fn program_folder(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    let words: Vec<&str> = lower.split(['-', '_', '.']).collect();
    !lower.starts_with('.')
        && words.len() >= 2
        && words.iter().all(|word| !word.is_empty())
        && words
            .last()
            .is_some_and(|word| PROGRAM_WORDS.contains(word))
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
pub(super) fn below_home(repository: &Path, home: &Path) -> bool {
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
