//! Hidden folders a language tool builds inside a project and rebuilds on
//! demand, such as `.venv` or `.pytest_cache`.
//!
//! Only a listing of a missing path asks for them: `ls -d ~/work/app/.venv`
//! before the environment is made prints `No such file or directory` and
//! nothing else. The list is kept apart from the build output folders a write
//! may pass through, because an environment holds programs that run later.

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

/// Whether every hidden name in `names`, a relative path below a directory
/// called `parent`, is regenerated build output or a language tool's own
/// output. Any other part than a plain name, such as `..`, fails.
pub(super) fn rebuilt_hidden_names(parent: Option<&OsStr>, names: &Path) -> bool {
    let mut parent = parent;
    names.components().all(|part| {
        let Component::Normal(name) = part else {
            return false;
        };
        let above = parent.replace(name);
        regenerated_hidden_names(above, Path::new(name))
            || (above.is_none_or(|above| above != "node_modules")
                && name
                    .to_str()
                    .is_some_and(|name| TOOL_OUTPUT_DIRECTORIES.contains(&name)))
    })
}
