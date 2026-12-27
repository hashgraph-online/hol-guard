//! Imports of a module the program may have written itself.
//!
//! `open('made.py', 'w').write(..)` and then `import made` runs code no check
//! opened: the file is not there yet when the command is judged. An import
//! that runs before the program's first write loads what the checks read, so
//! only a later one is held. No text says which file a write lands in, or
//! that a standard name is not shadowed by it, so neither is asked.

use std::borrow::Cow;
use std::sync::LazyLock;

use regex::Regex;

use super::{opens_to_write, spells_ascii_otherwise, PYTHON_CHANGES, PYTHON_WRITES};
use crate::pretool::script_content::python_path_entries::prose::{
    other_encoding, plain_end, prefix_before,
};

static IMPORT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bimport\b").expect("static pattern"));
/// Writers that name their file without `open`.
static OTHER_WRITERS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"\b(basicConfig|\w*Handler|FileIO|fdopen|fileinput|NamedTemporaryFile|mkstemp|",
        r"savetxt|tofile|urlretrieve)\b|\b(save\w*|to_\w+)\s*\(",
    ))
    .expect("static pattern")
});

/// Text run as code, or a module loaded without an `import` statement.
static RUNS_TEXT: LazyLock<Regex> = LazyLock::new(|| {
    // `re.compile` and other methods of that name run nothing.
    // The library runs text too: what it times, traces or debugs, the examples
    // in a document, the arguments in a logging file, a `.pth` line.
    Regex::new(concat!(
        r"__import__|__builtins__|__self__|\b(exec|eval|builtins)\b|(^|[^.\w])compile\b",
        r"|\b(timeit|cProfile|pdb|bdb|doctest|codeop|fileConfig|dictConfig|addsitedir",
        r"|addpackage|importfile|get_type_hints|ForwardRef|load_extension)\b",
        r"|\b(import|from)\b[^\n;]*\b(code|profile|trace)\b",
    ))
    .expect("static pattern")
});

/// Whether `source` may import a module after it wrote a file.
pub(super) fn imports_after_writing(source: &str) -> bool {
    imports_after(source, may_write)
}

/// Whether `source` may run as code a file that no check read as code: one it
/// wrote, copied, moved or linked to a module's name, or one whose text it
/// hands to the interpreter.
pub(in crate::pretool) fn runs_what_it_changed(source: &str) -> bool {
    // A line that ends in a backslash goes on in the next one, and a name in
    // other letters may be one of those above to Python.
    let joined = source.replace("\\\r\n", " ").replace("\\\n", " ");
    RUNS_TEXT.is_match(&joined)
        || spells_ascii_otherwise(source)
        || imports_after(source, |code| {
            may_write(code) || PYTHON_CHANGES.is_match(code)
        })
}

fn imports_after(source: &str, changes: impl Fn(&str) -> bool) -> bool {
    let code = code_only(source);
    IMPORT.find_iter(&code).any(|import| {
        // Text keeps its length, so the offset holds in both.
        let before = if at_top_level(&code[..import.start()]) {
            &source[..import.start()]
        } else {
            source
        };
        changes(before)
    })
}

fn may_write(code: &str) -> bool {
    PYTHON_WRITES.is_match(code) || opens_to_write(code) || OTHER_WRITERS.is_match(code)
}

/// Whether the statement that ends `before` runs once, where it stands. One
/// inside a function or a loop may run after the lines below it.
fn at_top_level(before: &str) -> bool {
    let (above, line) = before.rsplit_once('\n').unwrap_or(("", before));
    !line.starts_with(|c: char| c.is_whitespace())
        && !line.contains(':')
        && !above.trim_end_matches('\r').ends_with('\\')
}

/// `source` with the text of its strings and comments blanked in place, or as
/// it stands when a string in it cannot be followed.
fn code_only(source: &str) -> Cow<'_, str> {
    blanked(source).map_or(Cow::Borrowed(source), Cow::Owned)
}

fn blanked(source: &str) -> Option<String> {
    let bytes = source.as_bytes();
    if other_encoding(source) || source.replace("\r\n", "\n").contains('\r') {
        return None;
    }
    let mut code = bytes.to_vec();
    let mut at = 0;
    while let Some(&byte) = bytes.get(at) {
        let (start, end) = match byte {
            b'#' => (
                at,
                source[at..].find('\n').map_or(source.len(), |end| at + end),
            ),
            b'\'' | b'"' => {
                let triple = bytes.get(at..at + 3) == Some(&[byte; 3][..]);
                let end = plain_end(bytes, at, if triple { 3 } else { 1 })?;
                // A field of a formatted string may hold quotes of its own.
                let formatted = prefix_before(&bytes[..at])
                    .iter()
                    .any(|letter| b"fFtT".contains(letter));
                if formatted && source.get(at..end)?.contains('{') {
                    return None;
                }
                (at, end)
            }
            _ => {
                at += 1;
                continue;
            }
        };
        for blank in &mut code[start..end] {
            if *blank != b'\n' {
                *blank = b' ';
            }
        }
        at = end;
    }
    String::from_utf8(code).ok()
}

#[cfg(test)]
mod tests {
    use super::imports_after_writing;

    #[test]
    fn an_import_after_a_write_is_found() {
        for source in [
            "open('made.py', 'w').write(text)\nimport made",
            "import base64\nopen('made.py', 'w').write(text); import made",
            "import base64\nopen('json.py', 'w').write(text)\nimport json",
            "from pathlib import Path\nPath('pkg/made.py').write_text(text)\nfrom pkg import made",
            "from pathlib import Path\nPath('made.py').write_bytes(text)\nimport sys, made",
            "def later():\n    import made\nopen('made.py', 'w').write(text)\nlater()",
            "def later(): import made\nopen('made.py', 'w').write(text)\nlater()",
            "for n in (1, 2):\n  if n == 2: import made\n  open('made.py', 'w').write(text)",
            "open('made.py', 'w').write('''\nx\n''')\nimport made",
            "print(f'{n}')\nopen('made.py', 'w').write(text)\nimport made",
            "open('made.py', 'w').write('caf\u{e9}')\nimport made",
            "open('made.py', 'w').write(text)\nfrom pkg \\\nimport made",
            "import io\nio.FileIO('made.py', 'w').write(text)\nimport made",
            "import logging\nlogging.basicConfig(filename='made.py')\nimport made",
        ] {
            assert!(imports_after_writing(source), "{source}");
        }
    }

    #[test]
    fn an_import_before_the_first_write_is_left_alone() {
        for source in [
            "import json\nopen('a.json', 'w').write(json.dumps({}))",
            "import json, os; from pathlib import Path\nPath('a').write_text('b')",
            "\"\"\"Doc.\"\"\"\nimport json\n\nimport re\nopen('a', 'w').write('b')",
            "print('start')\nimport json\nopen('a', 'w').write('b')",
            // The import is part of the text it writes.
            "s = open('a.py').read()\ns = s.replace('import a', 'import b')\nopen('a.py', 'w').write(s)",
            "open('a.py', 'w').write('''import a\nimport b\n''')",
            "open('a.py', 'w').write('x') # then import a",
            // Nothing is written.
            "s = open('a').read()\nimport re\nprint(re.findall('b', s))",
            "def f():\n    import re\n    return re\nprint(f(), open('a').read())",
        ] {
            assert!(!imports_after_writing(source), "{source}");
        }
    }
}
