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

/// Any other way to reach the import path or load a module by location:
/// `path` imported by name, `site.addsitedir`, the import machinery itself,
/// `sys` named in a string, a lookup or evaluation by computed name, or a
/// frame, whose globals hold `sys` again.
static OTHER_PATH_REACH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"\bfrom\s+sys\s+import\b|\baddsitedir\b|\b(?:importlib|__import__|runpy|pkgutil|zipimport|imp|getattr\w*|setattr|delattr|operator|attrgetter|methodcaller|functools|vars|globals|locals|eval|exec|compile|inspect|gc|f_globals|f_locals|f_builtins|f_back|tb_frame|gi_frame|cr_frame)\b|['"]sys['"]"#).unwrap()
});

/// A statement that only imports `sys`, alone or among other modules.
static IMPORT_SYS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*import\s+(?:[\w.]+\s*,\s*)*sys(?:\s*,\s*[\w.]+)*\s*$").unwrap()
});

static SYS_WORD: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\bsys\b").unwrap());

/// `sys` values that hold arguments, streams or interpreter facts, which
/// lead nowhere else, and `sys` functions, which must be called on the spot:
/// a function value bound or passed on (`f = sys.exit`) leads back to `sys`
/// through its `__self__`, however that name is spelled at run time. The
/// standard streams may also have their read and write methods called.
static PLAIN_SYS_USE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\.(?:(?:argv|version|version_info|platform|executable|maxsize|byteorder|implementation|hexversion|stdin|stdout|stderr)\b\s*(?:$|[^\w.\s(])|(?:exit|getrecursionlimit|setrecursionlimit|getsizeof|getdefaultencoding|getfilesystemencoding|(?:stdin|stdout|stderr)\.(?:write|flush|read|readline|readlines|isatty|fileno))\s*\()").unwrap()
});

static DUNDER: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"__\w+?__").unwrap());

/// Double-underscore names that name a module, its metadata or a script
/// entry point. Any other one used outside its own `def` line (`__self__`,
/// `__dict__`, `__class__`) may walk back to `sys`.
const PLAIN_DUNDERS: &[&str] = &[
    "__name__",
    "__main__",
    "__file__",
    "__init__",
    "__all__",
    "__future__",
    "__version__",
    "__author__",
    "__doc__",
    "__slots__",
];

fn plain_dunder(code: &str, name: regex::Match<'_>) -> bool {
    PLAIN_DUNDERS.contains(&name.as_str())
        || code[..name.start()]
            .trim_end_matches([' ', '\t'])
            .ends_with("def")
}

/// Whether every statement of `code` that names `sys.path` adds one bare
/// absolute directory, and nothing reaches the import path another way. A
/// relative entry resolves from the working directory, and a computed one
/// (`os.getcwd() + '/lib'`) from nothing written here, so a reader that does
/// not know where the program starts cannot tell which modules it imports.
///
/// Every other mention of `sys` must be an `import sys` statement or a plain
/// read such as `sys.argv`; anything else (`m = sys`, `sys.__dict__`,
/// `sys.meta_path`, `import sys as s`) keeps the review, since a list of the
/// ways to reach the path would always miss one. Non-ASCII text keeps it too:
/// Python folds `ｓｙｓ` to `sys`, which no ASCII pattern here would see.
pub(super) fn only_absolute(code: &str) -> bool {
    code.is_ascii()
        && code.lines().all(comment_start_is_plain)
        && !OTHER_PATH_REACH.is_match(code)
        && DUNDER.find_iter(code).all(|name| plain_dunder(code, name))
        && code
            .lines()
            .map(|line| line.split('#').next().unwrap_or(line))
            .flat_map(|line| line.split(';'))
            .filter(|statement| SYS_WORD.is_match(statement))
            .all(|statement| {
                ABSOLUTE_ENTRY.is_match(statement)
                    || IMPORT_SYS.is_match(statement)
                    || only_plain_sys_use(statement)
            })
}

/// A `#` after a quote on the same line may sit inside a string, so the
/// split below could cut off a real statement; such a line keeps the review.
fn comment_start_is_plain(line: &str) -> bool {
    line.find('#')
        .is_none_or(|hash| !line[..hash].contains(['\'', '"']))
}

/// Whether `rest`, the statement text right after a `sys` value, reads it
/// plainly (`.argv`, `.stderr`, `.stdout.write(`), as [`only_absolute`]
/// requires of every `sys` it sees.
pub(super) fn plain_sys_use(rest: &str) -> bool {
    PLAIN_SYS_USE.is_match(rest)
}

fn only_plain_sys_use(statement: &str) -> bool {
    SYS_WORD.find_iter(statement).all(|word| {
        !statement[..word.start()].ends_with('.')
            && PLAIN_SYS_USE.is_match(&statement[word.end()..])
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
