//! Changes a Python program makes under a name the plain screen does not
//! read: a module it renames (`fs = os; fs.remove(..)`), a method it hands on
//! without calling it (`map(Path.unlink, files)`), or an attribute it looks up
//! by text (`sys.modules['os']`).
//!
//! The screen reads names, not values, so it holds every use of such a module
//! other than `os.name` and leaves telling them apart to the review.

use std::sync::LazyLock;

use regex::Regex;

use super::{call_arguments, PYTHON_CHANGES};

/// What may stand on either side of a dot: space, a continued line, a comment.
const GAP: &str = r"(?:\s|\\|#[^\n]*\n)*";

static AROUND_A_DOT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(&format!(r"{GAP}\.{GAP}")).expect("static pattern"));
/// A module that removes, moves or starts things, by any name it goes by.
static MODULE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b_?(os|shutil|posix)\b").expect("static pattern"));
/// A method that changes a file, called or handed on, and the lookups that
/// find one by text.
static CHANGE_BY_NAME: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"\.(unlink|rmdir|touch|l?chmod|symlink_to|hardlink_to|link_to|rename|move|",
        r"move_into|copy_into|modules|extractall|extract)\b",
        r"|\.copy\s*\(\s*[^)\s]",
        r"|\b(__dict__|methodcaller|attrgetter|getattr_static|setattr)\b",
        r"|\b(vars|locals)\s*\(|\bfrom\s+sys\s+import\b",
    ))
    .expect("static pattern")
});
static REPLACE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\.replace\b\s*(?P<call>\()?").expect("static pattern"));

/// Whether `source` may change a file, or start a program, under a name
/// [`PYTHON_CHANGES`] does not read.
pub(super) fn changes_by_another_name(source: &str) -> bool {
    let joined = AROUND_A_DOT.replace_all(source, ".");
    PYTHON_CHANGES.is_match(&joined) || [source, &joined].into_iter().any(renamed)
}

fn renamed(source: &str) -> bool {
    CHANGE_BY_NAME.is_match(source)
        || MODULE
            .find_iter(source)
            .any(|module| !named_plainly(source, module.start(), module.end()))
        || REPLACE.captures_iter(source).any(|found| {
            // A path's own `replace` takes one argument, text's takes two.
            let Some(call) = found.name("call") else {
                return true;
            };
            call_arguments(&source[call.end()..]).is_none_or(|arguments| {
                !matches!(arguments.len(), 2 | 3)
                    || arguments.iter().any(|argument| argument.starts_with('*'))
            })
        })
}

/// Whether the module at `start..end` is only imported under its own name, or
/// has one of its names read (`os.path`). The plain screen knows `os` and
/// `shutil` only, so `posix` and a private `tempfile._os` are always held.
fn named_plainly(source: &str, start: usize, end: usize) -> bool {
    if !matches!(&source[start..end], "os" | "shutil") {
        return false;
    }
    let after = &source[end..];
    if let Some(name) = after.trim_start().strip_prefix('.') {
        return name
            .trim_start()
            .starts_with(|c: char| c.is_alphabetic() || c == '_');
    }
    let statement = source[..start]
        .rsplit(['\n', ';', ':'])
        .next()
        .unwrap_or_default()
        .trim_start();
    let imports = statement.strip_prefix("import").is_some_and(|names| {
        names.starts_with(char::is_whitespace)
            && names
                .chars()
                .all(|c| c.is_alphanumeric() || c.is_whitespace() || "_.,".contains(c))
    });
    let after = after.trim_start_matches([' ', '\t', '\r']);
    imports && (after.is_empty() || after.starts_with([',', ';', '\n', '#']))
}

#[cfg(test)]
mod tests {
    use super::changes_by_another_name;

    #[test]
    fn a_change_under_another_name_is_found() {
        for source in [
            "import os\nfs = os\nfs.remove('a')",
            "import sys, os as fs\nfs.remove('a')",
            "import os\n(fs := os).remove('a')",
            "import os\n[os][0].remove('a')",
            "import os\ndef f(m): m.remove('a')\nf(os)",
            "import os\nfs = (os #x\n)\nfs.remove('a')",
            "import os\nos.\\\nremove('a')",
            "import os\n(os.#x\nremove('a'))",
            "import sys\nsys.modules['o' + 's'].remove('a')",
            "from sys import modules as m\nm['o' + 's'].remove('a')",
            "import tempfile\ntempfile._os.remove('a')",
            "import tempfile\nfs = tempfile._os\nfs.remove('a')",
            "from pathlib import os\nfs = os\nfs.remove('a')",
            "import posix\nposix.remove('a')",
            "import pathlib\nfs = vars(pathlib)['o' + 's']\nfs.remove('a')",
            "from pathlib import Path\nlist(map(Path.unlink, Path('.').iterdir()))",
            "from pathlib import Path\ngo = Path('a').unlink\ngo()",
            "from pathlib import Path\n(Path('a'). #x\nunlink())",
            "from pathlib import Path\nPath('a').rename(Path(str(Path('b'))))",
            "from pathlib import Path\nPath('a').replace(Path(str(Path('b'))))",
            "from pathlib import Path\nPath('a').replace(target='b')",
            "from pathlib import Path\ngo = Path('a').replace\ngo('b')",
            "from operator import methodcaller\nmethodcaller('unlink')(p)",
        ] {
            assert!(changes_by_another_name(source), "{source}");
        }
    }

    #[test]
    fn plain_reads_and_text_work_are_left_alone() {
        for source in [
            "import os\nprint(os.path.exists('a'), os.getcwd())",
            "import json, os, sys\nprint(os.environ.get('A'))",
            "import sys; import os # why\nprint(os.sep)",
            "s = open('a').read()\nopen('a', 'w').write(s.replace('b', 'c'))",
            "s = 'a'.replace('(', ')', 1)",
            "from pathlib import Path\nPath('a').write_text('b')",
            "# One sentence.\n# Another one.\nd = {}.copy()\nprint(d)",
            "import re\nprint(re.sub('a', 'b', 'c'))",
        ] {
            assert!(!changes_by_another_name(source), "{source}");
        }
    }
}
