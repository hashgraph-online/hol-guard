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

#[path = "python_path_entries_prose.rs"]
pub(super) mod prose;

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
/// a lookup or evaluation by computed name, code rebuilt from bytes or from a
/// code object (`pickle`, `marshal`, `ctypes`, `FunctionType`), the
/// `builtins` module, or a frame, whose globals hold `sys` again, and
/// `get_field`, which fetches attributes by a name that may be built from
/// pieces. Read from the program's code words ([`prose::code_words`]) when its
/// strings are provably prose.
static OTHER_PATH_REACH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"\bfrom\s+sys\s+import\b|\baddsitedir\b|\b(?:importlib|__import__|runpy|pkgutil|zipimport|imp|getattr\w*|setattr|delattr|operator|attrgetter|methodcaller|functools|vars|globals|locals|eval|exec|compile|inspect|gc|f_globals|f_locals|f_builtins|f_back|tb_frame|gi_frame|cr_frame|builtins|pickle|cPickle|cloudpickle|dill|marshal|shelve|copyreg|joblib|ctypes|codeop|FunctionType|CodeType|LambdaType|get_field)\b"#).unwrap()
});

/// `sys` named in a string (`modules['sys']`), read from the code as written.
static SYS_STRING: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"['"]sys['"]"#).unwrap());

/// `re.compile` builds a pattern, not code, so it is set aside before the
/// builtin `compile` is looked for, as the `urllib` screen does. Any other
/// dotted `compile` still counts (`print.__self__.compile` is the builtin),
/// and every way to bind `re` to something else (`builtins`, `importlib`,
/// a dunder) is refused on its own.
static RE_COMPILE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(^|[^\w.])re\.compile\b").unwrap());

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
///
/// For a program whose strings are provably prose, names are read from its
/// code words, with string and comment text blanked ([`prose::code_words`]),
/// so prose that mentions `eval` or `sys` counts for nothing. Any other
/// program is screened as written, over its code lines, and a `#` after a
/// quote keeps the review, as the statement split could cut a real statement
/// off inside a string.
pub(super) fn only_absolute(source: &str) -> bool {
    let source = source.replace("\r\n", "\n").replace('\r', "\n");
    // The words come from the source itself: the code lines split at `;`
    // without regard to quotes or comments, which would move string bounds.
    if let Some(words) = prose::code_words(&source) {
        return only_absolute_in(&source, &words);
    }
    let code = super::code_lines(super::Language::Python, &source);
    code.is_ascii() && code.lines().all(comment_start_is_plain) && only_absolute_in(&code, &code)
}

/// [`only_absolute`] over `code` and `words`, the same text with its prose
/// blanked or `code` itself. Byte offsets and lines agree between the two.
fn only_absolute_in(code: &str, words: &str) -> bool {
    !SYS_STRING.is_match(code)
        && !OTHER_PATH_REACH.is_match(&RE_COMPILE.replace_all(words, "${1}re.pattern"))
        && DUNDER
            .find_iter(words)
            .all(|name| plain_dunder(words, name))
        && statements(code, words)
            .filter(|(_, word)| SYS_WORD.is_match(word))
            .all(|(statement, word)| {
                ABSOLUTE_ENTRY.is_match(statement)
                    || IMPORT_SYS.is_match(word)
                    || only_plain_sys_use(word)
            })
}

/// The statements of `code` paired with the same span of `words`: each line
/// up to the first `#` of `words`, split at the `;`s of `words`.
fn statements<'a>(code: &'a str, words: &'a str) -> impl Iterator<Item = (&'a str, &'a str)> {
    code.split('\n')
        .zip(words.split('\n'))
        .flat_map(|(line, word_line)| {
            let end = word_line.find('#').unwrap_or(word_line.len());
            let mut start = 0;
            let mut cuts = word_line[..end]
                .match_indices(';')
                .map(|(at, _)| at)
                .chain(std::iter::once(end))
                .collect::<Vec<_>>()
                .into_iter();
            std::iter::from_fn(move || {
                let cut = cuts.next()?;
                let span = (start, cut);
                start = cut + 1;
                Some((&line[span.0..span.1], &word_line[span.0..span.1]))
            })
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
    use super::{entries, only_absolute};

    #[test]
    fn prose_that_names_a_reach_word_is_not_a_reach() {
        for code in [
            "\"\"\"Score the eval set and compile a report.\"\"\"\nimport json\n",
            "label = \"eval\"\nprint(label)",
            "import re\nWORD = re.compile(r\"\\w+\")\n",
            "print('done')  # eval later\n",
            "print(\"read the __doc__ of sys\")\nimport sys\nprint(sys.argv)",
        ] {
            assert!(only_absolute(code), "{code}");
        }
    }

    #[test]
    fn code_that_reaches_the_import_path_still_counts() {
        for code in [
            "eval(input())",
            "print(f\"{eval('1')}\")",
            "# \"\"\"\neval(x)\n# \"\"\"\n",
            "import pickle\npickle.loads(b'')",
            "import builtins",
            "import marshal",
            "from types import FunctionType",
            "import sys\nsys.modules['sys']",
            "x = 'a'; import importlib",
            "x = re.compile; compile('1', 'f', 'eval')",
            "print.__self__.compile('1', 'f', 'eval')",
            "m = sys",
        ] {
            assert!(!only_absolute(code), "{code}");
        }
    }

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
