//! Hidden folders a language tool builds inside a project and rebuilds on
//! demand, such as `.venv` or `.pytest_cache`.
//!
//! Only a listing of a missing path asks for them: `ls -d ~/work/app/.venv`
//! before the environment is made prints `No such file or directory` and
//! nothing else. The list is kept apart from the build output folders a write
//! may pass through, because an environment holds programs that run later. A
//! command that prints what is in a file, such as a recursive search, never
//! asks for them: the folder could be put there before it runs.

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

/// Whether every hidden name in `names`, a relative path below `above`, is
/// regenerated build output or a language tool's own output. No part of an
/// installed package is a project's tool output. Any other part than a plain
/// name, such as `..`, fails.
pub(super) fn rebuilt_hidden_names(above: &Path, names: &Path) -> bool {
    let mut parent = above.file_name();
    let installed = above
        .components()
        .chain(names.components())
        .any(|part| part.as_os_str() == "node_modules");
    names.components().all(|part| {
        let Component::Normal(name) = part else {
            return false;
        };
        regenerated_hidden_names(parent.replace(name), Path::new(name))
            || (!installed
                && name
                    .to_str()
                    .is_some_and(|name| TOOL_OUTPUT_DIRECTORIES.contains(&name)))
    })
}
