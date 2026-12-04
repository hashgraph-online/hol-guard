//! The directories a Python program adds to its own import path.
//!
//! `sys.path.insert(0, 'src')` followed by `import pkg` runs
//! `src/pkg/__init__.py`, which the import scan, resolving absolute imports
//! from the launch directory only, never read. Every string literal on a line
//! that names `sys.path` is taken as a directory the program may import from,
//! relative to the launch directory or as written when absolute, so the
//! modules found there are read too. Reading a directory the program does not
//! in fact add only reads more code; it never clears a finding.

use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use regex::Regex;

static STRING_LITERAL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"'([^'\n]+)'|"([^"\n]+)""#).unwrap());

/// The existing directories that string literals on `sys.path` lines of
/// `code` name, relative ones resolved from `root`.
pub(super) fn entries(code: &str, root: &Path) -> Vec<PathBuf> {
    code.lines()
        .filter(|line| line.contains("sys.path"))
        .flat_map(|line| STRING_LITERAL.captures_iter(line))
        .filter_map(|capture| capture.get(1).or_else(|| capture.get(2)))
        .map(|literal| root.join(literal.as_str()))
        .filter(|path| path.is_dir())
        .filter_map(|path| std::fs::canonicalize(path).ok())
        .collect()
}

/// Whether every line of `code` that names `sys.path` names only absolute
/// directories. A relative entry resolves from the working directory, and a
/// computed one from nothing written here, so a reader that does not know
/// where the program starts cannot tell which modules it imports.
pub(super) fn only_absolute(code: &str) -> bool {
    code.lines()
        .filter(|line| line.contains("sys.path"))
        .all(|line| {
            let mut literals = STRING_LITERAL
                .captures_iter(line)
                .filter_map(|capture| capture.get(1).or_else(|| capture.get(2)))
                .peekable();
            literals.peek().is_some()
                && literals.all(|literal| Path::new(literal.as_str()).is_absolute())
        })
}

#[cfg(test)]
mod tests {
    use super::entries;

    #[test]
    fn literals_on_sys_path_lines_name_import_directories() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join("src")).unwrap();
        std::fs::create_dir_all(root.path().join("lib")).unwrap();
        let src = std::fs::canonicalize(root.path().join("src")).unwrap();
        let lib = std::fs::canonicalize(root.path().join("lib")).unwrap();
        let absolute = format!("sys.path.append(\"{}\")", lib.display());
        assert_eq!(
            entries("sys.path.insert(0, 'src')", root.path()),
            std::slice::from_ref(&src)
        );
        assert_eq!(entries(&absolute, root.path()), [lib]);
        assert_eq!(
            entries("sys.path[:0] = ['src', 'missing']", root.path()),
            [src]
        );
        assert!(entries("open('src')\nprint('lib')", root.path()).is_empty());
    }
}
