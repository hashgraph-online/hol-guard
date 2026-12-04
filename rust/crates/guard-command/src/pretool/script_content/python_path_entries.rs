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

/// `sys.path.insert(0, '/abs')` or `sys.path.append("/abs")`: one statement
/// whose only argument after the index is a bare absolute literal.
static ABSOLUTE_ENTRY: LazyLock<Regex> = LazyLock::new(|| {
    let literal = r#"(?:'/[^'\\]*'|"/[^"\\]*")"#;
    Regex::new(&format!(
        r"^\s*sys\.path\.(?:insert\(\s*-?\d+\s*,\s*{literal}\s*\)|append\(\s*{literal}\s*\))\s*$"
    ))
    .unwrap()
});

/// Any other way to reach the import path: an aliased `sys`, `path` imported
/// by name, `site.addsitedir`, or `sys` fetched by a lookup.
static OTHER_PATH_REACH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"\bimport\s+sys\s+as\b|\bfrom\s+sys\s+import\b|\baddsitedir\b|\b(?:getattr|setattr|vars)\s*\(\s*sys\b|['"]sys['"]|\bsys\s+\.|\bsys\.\s"#).unwrap()
});

/// Whether every statement of `code` that names `sys.path` adds one bare
/// absolute directory, and nothing reaches the import path another way. A
/// relative entry resolves from the working directory, and a computed one
/// (`os.getcwd() + '/lib'`) from nothing written here, so a reader that does
/// not know where the program starts cannot tell which modules it imports.
pub(super) fn only_absolute(code: &str) -> bool {
    !OTHER_PATH_REACH.is_match(code)
        && code
            .lines()
            .map(|line| line.split('#').next().unwrap_or(line))
            .flat_map(|line| line.split(';'))
            .filter(|statement| statement.contains("sys.path"))
            .all(|statement| ABSOLUTE_ENTRY.is_match(statement))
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
