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
//! [`STRING_RESOLVER`] and nothing private; any other program is
//! screened as written.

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
/// helpers that import or evaluate what they are told, the frames and module
/// tables a string looks a name up in, the modules an inert one exposes that
/// run text (`dataclasses.inspect`), and child programs.
static STRING_RESOLVER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:format|format_map|vformat|get_field|Formatter|help|breakpoint|get_type_hints|get_annotations|ForwardRef|_eval_type|_evaluate|system|popen\w*|spawn\w*|posix_spawn\w*|exec[lv]\w*|startfile|modules|f_builtins|f_globals|f_locals|inspect|importlib|builtins|signature|eval_str|subprocess)\b").unwrap()
});

/// A private member of any object. An inert module's own internals may build
/// code from text (`dataclasses._create_fn`, `sys._getframe`), and nothing
/// here tells which object a name such as `self` holds.
static PRIVATE_MEMBER: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\.\s*_").unwrap());

static IMPORT_WORD: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\bimport\b").unwrap());

/// `import a, b.c as d`, alone in its statement.
static IMPORT_MODULES: LazyLock<Regex> = LazyLock::new(|| {
    let module = r"[\w.]+(?:\s+as\s+\w+)?";
    Regex::new(&format!(r"^\s*import\s+({module}(?:\s*,\s*{module})*)\s*$")).unwrap()
});

/// `from a.b import c, d`, or the first line of a bracketed list.
static IMPORT_FROM: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\s*from\s+(\w+)(?:\.\w+)*\s+import\b[\w\s,()*]*$").unwrap());

/// `from dataclasses import _create_fn`, also inside a bracketed list.
static PRIVATE_IMPORT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bimport\b(?:\s*\([^)]*|[^\n;(]*)[\s,(]_\w").unwrap());

/// The source encoding a comment on a line declares.
static ENCODING: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[ \t\x0c]*#.*?coding[:=][ \t]*([-\w.]*)").unwrap());

/// Whether the text declares an encoding under which its ASCII bytes may not
/// say what they show. `utf-7` spells a quote as `+ACI-`.
pub(in crate::pretool::script_content) fn other_encoding(code: &str) -> bool {
    code.lines()
        .take(2)
        .filter_map(|line| ENCODING.captures(line))
        .any(|found| {
            !matches!(
                found[1].to_ascii_lowercase().replace('_', "-").as_str(),
                "utf-8" | "utf8" | "ascii" | "us-ascii" | "latin-1" | "iso-8859-1"
            )
        })
}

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
    (!STRING_RESOLVER.is_match(&words)
        && !PRIVATE_MEMBER.is_match(&words)
        && !PRIVATE_IMPORT.is_match(&words)
        && imports_are_inert(&words))
    .then_some(words)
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
    if !code.is_ascii() || code.contains('\r') || other_encoding(code) {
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
pub(in crate::pretool::script_content) fn prefix_before(before: &[u8]) -> &[u8] {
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

pub(in crate::pretool::script_content) fn closes(
    bytes: &[u8],
    at: usize,
    quote: u8,
    quotes: usize,
) -> bool {
    bytes.get(at..at + quotes) == Some(&[quote; 3][..quotes])
}

/// The index just past a plain string opened at `start`. A backslash keeps
/// the next character from ending it, raw or not.
pub(in crate::pretool::script_content) fn plain_end(
    bytes: &[u8],
    start: usize,
    quotes: usize,
) -> Option<usize> {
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
