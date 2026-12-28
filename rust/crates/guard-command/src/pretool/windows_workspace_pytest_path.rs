//! A `PYTHONPATH=<folder>` in front of a virtual environment's pytest launcher.
//!
//! The setting only adds a place the contained run imports from. The run is
//! the read-only pytest profile on a private copy of the workspace, which takes
//! the folder as its own option, so the folder must be one the copy holds: a
//! plain relative name inside the workspace, outside the virtual environment
//! the launcher belongs to, an existing directory with no link anywhere in its
//! path and no folder the snapshot withholds (the copy leaves those out, so
//! the run would import from a path that matches nothing).
use super::{workspace_relative, Program};
use std::path::{Path, PathBuf};

/// `read` is the program the words after the setting make. It carries the
/// folder only when that is one pytest launcher with no setting of its own, or
/// one inline Python program (`python3 -c <source>`) or script with none.
pub(super) fn carried<'a>(
    value: &str,
    read: Option<(Program, &'a [&'a str])>,
    current: &Path,
) -> Option<(Program, &'a [&'a str])> {
    let (program, tail) = read?;
    let (launcher, tail) = match program {
        Program::Pytest {
            launcher,
            python_path: None,
        } => (launcher, tail),
        // The setting reaches the inline program as it reaches a heredoc's
        // (`PYTHONPATH=src python3 - <<'PY'`): the runner takes the folder as
        // its own option and checks it names a folder of the private copy.
        Program::Python {
            interpreter,
            runtime_arguments,
            source,
            environment,
            timeout_seconds,
        } if environment.is_empty()
            && workspace_relative(value)
            && copied_folder(&current.join(value), current) =>
        {
            return Some((
                Program::Python {
                    interpreter,
                    runtime_arguments,
                    source,
                    environment: vec![("PYTHONPATH".to_owned(), value.to_owned())],
                    timeout_seconds,
                },
                tail,
            ));
        }
        // A script takes it the same way. `-I` makes Python ignore the
        // setting, so with it the command does not say what it means to run.
        Program::PythonScript {
            interpreter,
            runtime_arguments,
            script,
            python_path: None,
        } if workspace_relative(value)
            && !runtime_arguments.iter().any(|flag| flag.contains('I'))
            && copied_folder(&current.join(value), current) =>
        {
            return Some((
                Program::PythonScript {
                    interpreter,
                    runtime_arguments,
                    script,
                    python_path: Some(value.to_owned()),
                },
                tail,
            ));
        }
        _ => return None,
    };
    if !workspace_relative(value) || !copied(value, &launcher, current) {
        return None;
    }
    Some((
        Program::Pytest {
            launcher,
            python_path: Some(value.to_owned()),
        },
        tail,
    ))
}

/// Folders the snapshot never copies (see the runner's withheld list), in
/// lower case.
const WITHHELD: [&str; 4] = [".git", "node_modules", "__pycache__", ".venv"];

fn lower(path: &Path) -> Vec<String> {
    path.components()
        .map(|part| part.as_os_str().to_string_lossy().to_ascii_lowercase())
        .collect()
}

/// Whether `folder`, read from `current`, lies outside the virtual
/// environment `launcher` belongs to and is reached through no link.
fn copied(folder: &str, launcher: &str, current: &Path) -> bool {
    let Some(environment) = current
        .join(launcher)
        .parent()
        .and_then(Path::parent)
        .map(Path::to_path_buf)
    else {
        return false;
    };
    let entry = current.join(folder);
    // A folder inside the environment would put its packages ahead of the
    // ones the run was installed with, which this setting is not for.
    if lower(&entry).starts_with(&lower(&environment)) {
        return false;
    }
    if !copied_folder(&entry, current) {
        return false;
    }
    // A link or junction elsewhere that leads into the environment.
    match (
        std::fs::canonicalize(&entry),
        std::fs::canonicalize(&environment),
    ) {
        (Ok(entry), Ok(environment)) => !lower(&entry).starts_with(&lower(&environment)),
        (Err(_), _) => true,
        (Ok(_), Err(_)) => false,
    }
}

/// Whether the private copy holds `entry`: no part of its path below
/// `current` is a folder the snapshot withholds or matches a credential
/// pattern, and it is an existing directory reached through no link.
fn copied_folder(entry: &Path, current: &Path) -> bool {
    !lower(entry)
        .iter()
        .skip(lower(current).len())
        .any(|part| WITHHELD.contains(&part.as_str()))
        && !credential_path(entry, current)
        && plain_directory(entry, current)
}

/// Whether the folder's path below `current` matches a credential pattern:
/// the snapshot withholds those too, with the same patterns. A pattern set
/// that fails to compile counts as a match, as the runner refuses then.
fn credential_path(entry: &Path, current: &Path) -> bool {
    let Ok(below) = entry.strip_prefix(current) else {
        return true;
    };
    let text = below
        .components()
        .map(|part| part.as_os_str().to_string_lossy())
        .collect::<Vec<_>>()
        .join("/");
    crate::credential_patterns::patterns()
        .iter()
        .any(|pattern| match regex::Regex::new(pattern) {
            Ok(found) => found.is_match(&text),
            Err(_) => true,
        })
}

/// Whether `entry` exists and every part of it below `current` is a real
/// directory, not a link or junction.
fn plain_directory(entry: &Path, current: &Path) -> bool {
    let Ok(below) = entry.strip_prefix(current) else {
        return false;
    };
    let mut path: PathBuf = current.to_path_buf();
    below.components().all(|part| {
        path.push(part);
        std::fs::symlink_metadata(&path)
            .is_ok_and(|data| !data.file_type().is_symlink() && data.is_dir())
    })
}

#[cfg(test)]
#[path = "windows_workspace_pytest_path_tests.rs"]
mod tests;
