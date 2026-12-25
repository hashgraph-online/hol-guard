//! Which strings in a Python source name a path outside the workspace: an
//! absolute or home path, a Windows drive or network share, a relative path
//! that climbs out, or a `.git` directory.

use super::super::system_files::lexical;
use super::shell::{command_reaches, unquote};

/// Calls that read or walk the path they are given first.
const PATH_CALLS: &[&str] = &[
    "listdir",
    "scandir",
    "walk",
    "chdir",
    "Path",
    "PurePath",
    "PosixPath",
    "glob",
    "iglob",
    "open",
    "join",
    "rmtree",
    "iterdir",
    "stat",
    "lstat",
    "exists",
    "isdir",
    "access",
];

/// Absolute paths a contained program may name: the shared temporary
/// directory and the standard streams.
fn absolute_path_stays_local(path: &str) -> bool {
    let resolved = lexical(path);
    matches!(
        resolved.as_str(),
        "/tmp" | "/private/tmp" | "/dev/null" | "/dev/stdin" | "/dev/stdout" | "/dev/stderr"
    ) || resolved.starts_with("/tmp/")
        || resolved.starts_with("/private/tmp/")
}

/// Whether a string in `program`, read as the value Python gives it, starts
/// with a path in the shared temporary directory, which
/// [`absolute_path_stays_local`] lets a program name. Strings that are joined
/// are also read as the one they make, and one with no value to read counts.
pub(in crate::pretool::script_content) fn names_shared_temporary(program: &str) -> bool {
    let shared = |text: &str| {
        text.starts_with('/') && !text.starts_with("/dev/") && absolute_path_stays_local(text)
    };
    let mut unread = false;
    let found = super::literals(program, &mut unread);
    let (mut joined, mut end) = (String::new(), None);
    unread
        || found.iter().any(|literal| {
            let Some(value) = literal.value.as_deref() else {
                return true;
            };
            if !end.is_some_and(|end| super::joins(&program[end..literal.start])) {
                joined.clear();
            }
            end = Some(literal.end);
            joined.push_str(value);
            shared(value) || shared(&joined)
        })
}

/// Whether a relative path climbs above the directory it starts from once
/// its `..` components are applied, as `..`, `../x` and `pkg/../..` do.
fn climbs_out(path: &str) -> bool {
    let mut depth = 0usize;
    for part in path.split(['/', '\\']) {
        match part {
            "" | "." => {}
            ".." => match depth.checked_sub(1) {
                Some(up) => depth = up,
                None => return true,
            },
            _ => depth += 1,
        }
    }
    false
}

/// Whether one word of a string names a path outside the workspace or inside
/// a `.git` directory, the latter even under the temporary directory. A bare
/// `~name` counts only as the whole string, so prose such as `'~ approx'`
/// does not.
fn word_reaches(word: &str, alone: bool) -> bool {
    // Checked before shell unquoting, which would drop the backslashes.
    if word
        .split('=')
        .any(|path| windows_host_path(path) || (path.contains("..\\") && climbs_out(path)))
    {
        return true;
    }
    let word = unquote(word);
    let word = word.as_str();
    word.split(['/', '=']).any(|part| part == ".git")
        || word.split('=').any(|path| path_reaches(path, alone))
}

/// A Windows drive or network path (`C:/x`, `C:\x`, `\\host\share`,
/// `//host/share`): it names the host as an absolute path does. Backslashes
/// used as text, as in an escape table, are let through by `text_use`.
fn windows_host_path(path: &str) -> bool {
    let mut chars = path.chars();
    let (first, second, third) = (chars.next(), chars.next(), chars.next());
    (first.is_some_and(|c| c.is_ascii_alphabetic())
        && second == Some(':')
        && matches!(third, Some('/' | '\\')))
        || path.starts_with("\\\\")
        || path.strip_prefix("//").is_some_and(|rest| {
            rest.starts_with(|c: char| c.is_ascii_alphanumeric()) && rest.contains('/')
        })
}

fn path_reaches(path: &str, alone: bool) -> bool {
    let mut chars = path.chars();
    let first = chars.next();
    let second = chars.next();
    if first == Some('/')
        && second.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.')
    {
        return !absolute_path_stays_local(path);
    }
    if windows_host_path(path) {
        return true;
    }
    if let Some(rest) = path.strip_prefix('~') {
        let name_end = rest
            .find(|c: char| !(c.is_alphanumeric() || c == '_' || c == '.' || c == '-'))
            .unwrap_or(rest.len());
        return rest[name_end..].starts_with('/') || (alone && name_end == rest.len());
    }
    path.contains("..") && climbs_out(path)
}

/// Whether one string value reaches past the workspace: through any shell
/// command in it that signals processes, writes Git configuration or lists
/// the root directory, or through any word that names an outside path.
pub(super) fn literal_reaches(text: &str) -> bool {
    let alone = text.split_whitespace().count() == 1;
    text.split([';', '&', '|', '\n', '(', ')', '`', '{', '}'])
        .any(command_reaches)
        || text
            .split_whitespace()
            .any(|word| word_reaches(word, alone))
}

/// A string that is only a root, `/` or a run of backslashes: it names the
/// host only when a call that reads a path is given it (`path_call_before`),
/// or, for backslashes, unless it is used as text (`text_use`).
pub(super) fn root_alone(value: &str) -> bool {
    value == "/" || backslashes(value)
}

/// A non-empty run of backslashes only.
pub(super) fn backslashes(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|byte| byte == b'\\')
}

/// String methods whose first argument is text to find, split on or strip,
/// never a path.
const TEXT_CALLS: &[&str] = &[
    "split",
    "rsplit",
    "count",
    "find",
    "rfind",
    "index",
    "rindex",
    "strip",
    "lstrip",
    "rstrip",
    "startswith",
    "endswith",
    "partition",
    "rpartition",
    "removeprefix",
    "removesuffix",
    "replace",
];

/// The receiver text and the name of the call a literal is the first
/// argument of, as `os` and `listdir` in `os.listdir(`.
fn call_before(before: &str) -> Option<(&str, &str)> {
    let rest = before.trim_end().strip_suffix('(')?.trim_end();
    let name_start = rest
        .char_indices()
        .rev()
        .take_while(|(_, c)| c.is_alphanumeric() || *c == '_')
        .last()
        .map_or(rest.len(), |(index, _)| index);
    Some((rest[..name_start].trim_end(), &rest[name_start..]))
}

/// Whether the text before a literal ends in a call that reads or walks the
/// path it is given first, as in `os.listdir(`. A method of a string literal,
/// as `"".join(`, reads no path.
pub(super) fn path_call_before(before: &str) -> bool {
    call_before(before)
        .is_some_and(|(receiver, name)| PATH_CALLS.contains(&name) && !string_receiver(receiver))
}

/// Whether the string `value` after `before` is dots that a call takes off the
/// ends of a named string, as in `name.lstrip('.')`. `str.lstrip('.')` gives
/// the dots back instead, and `str.strip('/')` the root.
pub(super) fn stripped_dots(before: &str, value: &str) -> bool {
    !value.is_empty()
        && value.bytes().all(|byte| byte == b'.')
        && call_before(before).is_some_and(|(receiver, name)| {
            matches!(name, "strip" | "lstrip" | "rstrip")
                && receiver.strip_suffix('.').is_some_and(|named| {
                    let start = named
                        .rfind(|c: char| !(c.is_alphanumeric() || c == '_'))
                        .map_or(0, |at| at + 1);
                    !matches!(
                        &named[start..],
                        "" | "str" | "bytes" | "bytearray" | "__class__"
                    )
                })
        })
}

/// Names that look a function up at run time, so any path function could
/// be reached through them.
const DYNAMIC_LOOKUPS: &[&str] = &[
    "getattr",
    "__getattribute__",
    "__dict__",
    "vars",
    "globals",
    "locals",
    "eval",
    "exec",
    "compile",
    "__import__",
    "importlib",
    "operator",
    "attrgetter",
    "methodcaller",
    "builtins",
    // Re-exported attributes reach file-system modules from a text module,
    // as `typing.sys.modules["os"]`.
    "sys",
    "modules",
    "os",
    "posix",
    "nt",
    "io",
    "pathlib",
    "shutil",
    "glob",
    "subprocess",
    "ctypes",
];

/// Whether a name looks a function up at run time: one in `DYNAMIC_LOOKUPS`
/// or any dunder name such as `__globals__` or `__subclasses__`, except the
/// `__name__ == "__main__"` guard.
fn dynamic_lookup(name: &str) -> bool {
    DYNAMIC_LOOKUPS.contains(&name)
        || (name.starts_with("__") && !matches!(name, "__name__" | "__main__"))
}

/// Modules that only work on text and data in memory: they read no path.
const TEXT_MODULES: &[&str] = &[
    "json",
    "re",
    "string",
    "textwrap",
    "unicodedata",
    "html",
    "collections",
    "itertools",
    "functools",
    "math",
    "typing",
    "dataclasses",
    "enum",
    "pprint",
];

/// Whether `code` imports a module beyond the in-memory text and data
/// modules in `TEXT_MODULES`. Every path function other than `open` needs
/// such an import, so an escape-table key is let through only in a program
/// that makes none: a fixed list of path functions alone would always miss
/// some. The names `from m import` binds and the alias after `as` are not
/// modules and are skipped.
pub(super) fn imports_beyond_text(code: &str) -> bool {
    #[derive(PartialEq)]
    enum State {
        Code,
        Modules,
        FromModule,
        FromNames,
        Alias,
    }
    let word = |c: char| c.is_alphanumeric() || c == '_';
    let (mut start, mut state) = (None, State::Code);
    for (index, c) in code.char_indices().chain([(code.len(), '\n')]) {
        if let (false, Some(begin)) = (word(c), start) {
            start = None;
            let name = &code[begin..index];
            state = match (name, state) {
                ("from", _) => State::FromModule,
                ("import", State::FromModule) => State::FromNames,
                ("import", _) => State::Modules,
                ("as", State::Modules) => State::Alias,
                (_, State::Alias) => State::Modules,
                (_, state @ (State::Code | State::FromNames)) => state,
                (_, state) if TEXT_MODULES.contains(&name) => state,
                _ => return true,
            };
        } else if word(c) && start.is_none() {
            start = Some(index);
        }
        // A statement ends at `;` or at a line end that no `\` continues;
        // a `from m import (` list also runs on after `(` or `,`.
        let ends = match c {
            ';' => state != State::FromNames,
            '\n' if state != State::Code => {
                let line = code[..index].trim_end();
                !line.ends_with('\\') && (state != State::FromNames || !line.ends_with(['(', ',']))
            }
            _ => false,
        };
        if ends {
            state = State::Code;
        }
    }
    false
}

/// Whether `code` names a function that reads or walks a path anywhere, as
/// a call, an alias (`ls = os.listdir`) or a string (`"listdir"`), or names
/// a run-time lookup (`getattr`) that could reach one. A method of a string
/// literal, as `"".join`, is no such function. An escape-table key is let
/// through only in a program that names none, since its keys could
/// otherwise be given to one. Callers also pass each decoded string value,
/// so an escaped name such as `"\x6cistdir"` counts.
pub(super) fn names_a_path_call(code: &str) -> bool {
    let word = |c: char| c.is_alphanumeric() || c == '_';
    let mut start = None;
    for (index, c) in code.char_indices().chain([(code.len(), ' ')]) {
        match (word(c), start) {
            (true, None) => start = Some(index),
            (false, Some(begin)) => {
                start = None;
                let name = &code[begin..index];
                if dynamic_lookup(name)
                    || (PATH_CALLS.contains(&name) && !string_receiver(code[..begin].trim_end()))
                {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

/// Whether a call's receiver is a string literal, as `"".` in `"".join(`:
/// `os.replace(` or `Path(x).replace(` move files, a string's does not.
fn string_receiver(receiver: &str) -> bool {
    receiver
        .strip_suffix('.')
        .is_some_and(|receiver| receiver.trim_end().ends_with(['"', '\'']))
}

/// Whether a backslash literal is used as text, not as a path: the first
/// argument of a string literal's method such as `.split(`, or the key of a
/// dictionary entry whose value is a single escape, as in an escape
/// table `{"\\\\": "\\u005c"}`. `partner` is that entry's value, given
/// only when the program names no path call (`names_a_path_call`).
pub(super) fn text_use(before: &str, partner: Option<&str>) -> bool {
    let method = call_before(before)
        .is_some_and(|(receiver, name)| string_receiver(receiver) && TEXT_CALLS.contains(&name));
    method || partner.is_some_and(escape)
}

/// A value an escape table maps to: one backslash, quote or control
/// character, as `"\"` or `"\n"` give, or the escape sequence text
/// that writes one, as `"\\u005c"`, `"\\\\"` or `"\\t"` give.
fn escape(value: &str) -> bool {
    let mut chars = value.chars();
    let single = chars
        .next()
        .is_some_and(|c| c == '\\' || c == '"' || c == '\'' || c.is_control())
        && chars.next().is_none();
    single || escape_sequence(value)
}

/// The text of one escape sequence: a backslash and one escape letter or
/// quote, or `\x`, `\u` or `\U` with exactly 2, 4 or 8 hex digits.
fn escape_sequence(value: &str) -> bool {
    let Some(rest) = value.strip_prefix('\\') else {
        return false;
    };
    let mut chars = rest.chars();
    let Some(kind) = chars.next() else {
        return false;
    };
    let digits = chars.as_str();
    let hex =
        |count: usize| digits.len() == count && digits.bytes().all(|byte| byte.is_ascii_hexdigit());
    match kind {
        'x' => hex(2),
        'u' => hex(4),
        'U' => hex(8),
        '\\' | '"' | '\'' | '/' | '0' | 'a' | 'b' | 'f' | 'n' | 'r' | 't' | 'v' => {
            digits.is_empty()
        }
        _ => false,
    }
}
