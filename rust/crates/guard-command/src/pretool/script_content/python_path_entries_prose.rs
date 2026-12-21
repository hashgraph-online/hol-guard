//! The words a Python program's code says, apart from the prose it carries.
//!
//! A docstring that says "score the eval set", a value such as
//! `label = "eval"` and a comment that mentions `compile` name nothing the
//! program calls, so the import path screen may read names from the code with
//! that prose blanked out. Text stops being prose as soon as something turns a
//! string into an object or runs it (`string.Formatter().get_field`,
//! `pydoc.locate`, `mock.patch`, `timeit`, `get_type_hints`), and there is no
//! complete list of those. So the text is blanked only for a program whose
//! imports all come from [`INERT_MODULES`] and that uses none of
//! [`STRING_RESOLVER`]; any other program is screened as written.

use std::sync::LazyLock;

use regex::Regex;

/// Standard modules that neither look a name up from a string nor run one,
/// apart from the members [`STRING_RESOLVER`] names.
const INERT_MODULES: &[&str] = &[
    "__future__",
    "abc",
    "argparse",
    "array",
    "base64",
    "binascii",
    "bisect",
    "calendar",
    "collections",
    "contextlib",
    "copy",
    "csv",
    "dataclasses",
    "datetime",
    "decimal",
    "difflib",
    "enum",
    "errno",
    "fnmatch",
    "fractions",
    "glob",
    "gzip",
    "hashlib",
    "heapq",
    "hmac",
    "html",
    "io",
    "itertools",
    "json",
    "math",
    "os",
    "pathlib",
    "pprint",
    "random",
    "re",
    "secrets",
    "shlex",
    "shutil",
    "statistics",
    "struct",
    "sys",
    "tarfile",
    "tempfile",
    "textwrap",
    "time",
    "typing",
    "unicodedata",
    "uuid",
    "zipfile",
    "zlib",
];

/// Names, in code, that resolve or run a string: format-field lookups, the
/// helpers that import or evaluate what they are told, and child programs.
static STRING_RESOLVER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:format|format_map|vformat|get_field|Formatter|help|breakpoint|get_type_hints|get_annotations|ForwardRef|_eval_type|_evaluate|system|popen\w*|spawn\w*|posix_spawn\w*|exec[lv]\w*|startfile)\b").unwrap()
});

static IMPORT_WORD: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\bimport\b").unwrap());

/// `import a, b.c as d`, alone in its statement.
static IMPORT_MODULES: LazyLock<Regex> = LazyLock::new(|| {
    let module = r"[\w.]+(?:\s+as\s+\w+)?";
    Regex::new(&format!(r"^\s*import\s+({module}(?:\s*,\s*{module})*)\s*$")).unwrap()
});

/// `from a.b import c, d`, or the first line of a bracketed list.
static IMPORT_FROM: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\s*from\s+(\w+)(?:\.\w+)*\s+import\b[\w\s,()*]*$").unwrap());

/// A source encoding other than UTF-8, which changes what the text says.
static OTHER_ENCODING: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)\A(?:.*\n)??[ \t\x0c]*#.*?coding[:=][ \t]*(?:[^uU \t]|[uU][^tT])").unwrap()
});

/// `code` with the text inside each plain string literal and after each
/// comment's `#` replaced by spaces. Quotes, prefixes, the `#` and every line
/// break stay where they were, so byte offsets, lines, statements and
/// comment starts line up with `code`. A formatted string keeps its text,
/// since its replacement fields are code.
///
/// `None` when the text cannot be proven to be prose: see [`blanked`] for the
/// readings that may differ from Python's, and the module note for programs
/// that can turn a string back into code.
pub(super) fn code_words(code: &str) -> Option<String> {
    let words = blanked(code)?;
    (!STRING_RESOLVER.is_match(&words) && imports_are_inert(&words)).then_some(words)
}

fn imports_are_inert(words: &str) -> bool {
    let inert = |module: &str| {
        let root = module.split(['.', ' ', '\t']).next().unwrap_or_default();
        INERT_MODULES.contains(&root)
    };
    words
        .lines()
        .flat_map(|line| line.split('#').next().unwrap_or_default().split(';'))
        .filter(|statement| IMPORT_WORD.is_match(statement))
        .all(|statement| {
            if let Some(found) = IMPORT_FROM.captures(statement) {
                return inert(&found[1]);
            }
            IMPORT_MODULES
                .captures(statement)
                .is_some_and(|found| found[1].split(',').all(|module| inert(module.trim())))
        })
}

/// [`code_words`] before the check on what the program can do with a string.
/// The text is read as Python tokenizes it. `None` for text that is not
/// ASCII, a bare carriage return, another source encoding, a string that does
/// not close, a template string (its fields run), a formatted string this
/// reader cannot follow ([`formatted_end`]) or one that holds a `#` or `;`,
/// which a statement split would misread, and a line continued with `\`.
fn blanked(code: &str) -> Option<String> {
    if !code.is_ascii() || code.contains('\r') || OTHER_ENCODING.is_match(code) {
        return None;
    }
    let bytes = code.as_bytes();
    let mut words = bytes.to_vec();
    let mut at = 0;
    while let Some(&byte) = bytes.get(at) {
        match byte {
            b'#' => {
                let end = code[at..].find('\n').map_or(code.len(), |end| at + end);
                blank(&mut words[at + 1..end]);
                at = end;
            }
            b'\'' | b'"' => {
                let prefix = prefix_before(&bytes[..at]);
                if prefix.iter().any(|byte| b"tT".contains(byte)) {
                    return None;
                }
                let quotes = if bytes.get(at..at + 3) == Some(&[byte; 3][..]) {
                    3
                } else {
                    1
                };
                if prefix.iter().any(|byte| b"fF".contains(byte)) {
                    let end = formatted_end(bytes, at, quotes)?;
                    if code[at..end].contains(['#', ';']) {
                        return None;
                    }
                    at = end;
                } else {
                    let end = plain_end(bytes, at, quotes)?;
                    blank(&mut words[at + quotes..end - quotes]);
                    at = end;
                }
            }
            _ => at += 1,
        }
    }
    let words = String::from_utf8(words).ok()?;
    (!words.contains("\\\n")).then_some(words)
}

/// The string prefix letters directly before a quote, or nothing when the
/// word there is a longer name (`if'x'`), after which the string is plain.
fn prefix_before(before: &[u8]) -> &[u8] {
    let length = before
        .iter()
        .rev()
        .take_while(|&&byte| byte == b'_' || byte.is_ascii_alphanumeric())
        .count();
    let word = &before[before.len() - length..];
    if word.len() <= 2 && word.iter().all(|byte| b"rRbBuUfFtT".contains(byte)) {
        word
    } else {
        &[]
    }
}

fn closes(bytes: &[u8], at: usize, quote: u8, quotes: usize) -> bool {
    bytes.get(at..at + quotes) == Some(&[quote; 3][..quotes])
}

/// The index just past a plain string opened at `start`. A backslash keeps
/// the next character from ending it, raw or not.
fn plain_end(bytes: &[u8], start: usize, quotes: usize) -> Option<usize> {
    let quote = bytes[start];
    let mut at = start + quotes;
    loop {
        match *bytes.get(at)? {
            b'\\' => at += 2,
            _ if closes(bytes, at, quote, quotes) => return Some(at + quotes),
            b'\n' if quotes == 1 => return None,
            _ => at += 1,
        }
    }
}

/// The index just past a formatted string opened at `start`. `None` when it
/// does not close, or a replacement field holds a quote: since Python 3.12 a
/// field may nest the string's own quotes, and telling that apart from a
/// string left open takes a full parser.
fn formatted_end(bytes: &[u8], start: usize, quotes: usize) -> Option<usize> {
    let quote = bytes[start];
    let mut at = start + quotes;
    let mut depth = 0usize;
    loop {
        let byte = *bytes.get(at)?;
        if depth == 0 {
            match byte {
                // `\{` still opens a field.
                b'\\' if !matches!(bytes.get(at + 1), Some(b'{' | b'}')) => at += 1,
                _ if closes(bytes, at, quote, quotes) => return Some(at + quotes),
                b'\n' if quotes == 1 => return None,
                b'{' | b'}' if bytes.get(at + 1) == Some(&byte) => at += 1,
                b'{' => depth = 1,
                _ => {}
            }
        } else {
            match byte {
                b'\'' | b'"' => return None,
                b'\n' if quotes == 1 => return None,
                b'{' => depth += 1,
                b'}' => depth -= 1,
                _ => {}
            }
        }
        at += 1;
    }
}

fn blank(bytes: &mut [u8]) {
    for byte in bytes.iter_mut().filter(|byte| **byte != b'\n') {
        *byte = b' ';
    }
}

#[cfg(test)]
#[path = "python_path_entries_prose_tests.rs"]
mod tests;
