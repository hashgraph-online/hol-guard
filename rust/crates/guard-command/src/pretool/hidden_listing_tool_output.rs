//! Hidden folders a language tool builds inside a project and rebuilds on
//! demand, such as `.venv` or `.pytest_cache`.
//!
//! Only a listing of a missing path asks for them: `ls -d ~/work/app/.venv`
//! before the environment is made prints `No such file or directory` and
//! nothing else. The list is kept apart from the build output folders a write
//! may pass through, because an environment holds programs that run later. A
//! command that prints what is in a file, such as a recursive search, never
//! asks for them: the folder could be put there before it runs.

use std::ffi::OsStr;
use std::path::{Component, Path};

use crate::pretool::safe_writes::screens::regenerated_hidden_names;

/// None of these is where a tool keeps a login or settings of its own.
const TOOL_OUTPUT_DIRECTORIES: [&str; 8] = [
    ".eggs",
    ".hypothesis",
    ".mypy_cache",
    ".nox",
    ".pytest_cache",
    ".ruff_cache",
    ".tox",
    ".venv",
];

/// Folders that hold installed packages.
const INSTALLED_PACKAGES: [&str; 3] = ["dist-packages", "node_modules", "site-packages"];

/// Whether every hidden name in `names`, a relative path below `above`, is
/// regenerated build output or a language tool's own output. No part of an
/// installed package is a project's tool output, however its folder is
/// capitalized, and neither is anything below a hidden folder of the
/// repository that is there already and is not build output itself. Any other
/// part than a plain name, such as `..`, fails.
pub(super) fn rebuilt_hidden_names(above: &Path, names: &Path) -> bool {
    let mut parent = above.file_name();
    let installed = above.components().chain(names.components()).any(|part| {
        INSTALLED_PACKAGES
            .iter()
            .any(|folder| part.as_os_str().eq_ignore_ascii_case(folder))
    });
    let hidden_above = above
        .ancestors()
        .take_while(|folder| !folder.join(".git").exists())
        .any(|folder| {
            folder.file_name().is_some_and(|name| {
                name.to_string_lossy().starts_with('.')
                    && !regenerated_hidden_names(
                        folder.parent().and_then(Path::file_name),
                        Path::new(name),
                    )
                    && !tool_output(name)
            })
        });
    names.components().all(|part| {
        let Component::Normal(name) = part else {
            return false;
        };
        regenerated_hidden_names(parent.replace(name), Path::new(name))
            || (!installed && !hidden_above && tool_output(name))
    })
}

fn tool_output(name: &OsStr) -> bool {
    name.to_str()
        .is_some_and(|name| TOOL_OUTPUT_DIRECTORIES.contains(&name))
}
