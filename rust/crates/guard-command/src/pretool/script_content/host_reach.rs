//! Programs fed on standard input that reach past the workspace.
//!
//! The workspace sandbox withholds the network and the home directory, but a
//! contained program still sees the rest of the host: it can list and read
//! system directories, enumerate and signal other processes, read the
//! clipboard or the screen, and rewrite the checkout's own Git configuration.
//! A Python program fed on standard input that asks for one of those things
//! is not one the sandbox makes safe, so it keeps its review instead of being
//! routed into containment. The screen reads the program's own source and
//! the local modules it imports:
//!
//! - imports of modules that observe or control other processes, the
//!   clipboard, the screen or the input devices (`psutil`, `pyperclip`,
//!   `PIL.ImageGrab`, `pynput`, `ctypes`, ...);
//! - calls that signal another process (`kill`, `killpg`, `pthread_kill`
//!   from `os` or `signal`, under any name they are imported as);
//! - code built at run time (`eval`, `exec`, `compile`, `__import__`, also
//!   through `builtins`, and `importlib.import_module`), which the scan
//!   cannot read, unless it imports a constant name (`constant_import`);
//! - a string that names a path outside the workspace, on its own or as a
//!   word of a command line: an absolute path other than the shared temporary
//!   directory and the standard streams (a `sys.path` entry naming the
//!   admitted workspace reads as relative, see `host_reach_workspace`), the
//!   root directory, a relative path
//!   that climbs above where it starts, or a home-directory path;
//! - a string that names a path inside a `.git` directory, wherever it is;
//! - a command line, as one string or as an argument list, with a command
//!   that signals processes (`kill`, `pkill`, `killall`) or writes Git
//!   configuration (`git config` other than a read). Every command of a
//!   string counts, with shell quotes removed and after any leading
//!   redirections and reserved words (`if ...; then`). After a wrapper such
//!   as `env`, `sudo`, `taskset` or `sh -c`, and after `find -exec`, any
//!   later word may be the command, so an option value cannot hide it; `kill`
//!   with a process operand, `pkill` and `killall` count wherever they are.
//!
//! Strings are read as the value Python gives them, escapes decoded; one
//! whose value the scan cannot resolve keeps its review. Literals joined
//! with `+` or written next to each other are also read as the one string
//! they make. A formatted string is read with a field that is one string
//! constant standing for that string and any other field for an unknown
//! word, its expression scanned on its own. Fields that make one word
//! together are also read with every combination of the string constants
//! inside them, padded as their format spec pads them.
//!
//! Starting a program (`subprocess`, `os.system`) is not itself a reason to
//! hold: the program runs in the same sandbox, and the command line it is
//! given is read here like any other string.

use std::sync::LazyLock;

use regex::Regex;

#[path = "host_reach_computed.rs"]
mod computed;
#[path = "host_reach_fold.rs"]
mod fold;
#[path = "host_reach_literals.rs"]
mod literals;
#[path = "host_reach_shell.rs"]
mod shell;
#[path = "host_reach_signals.rs"]
mod signals;

pub(in crate::pretool) use computed::python_reaches_host_beyond_dynamic_code;
#[path = "host_reach_workspace.rs"]
mod workspace;

use super::system_files::lexical;
use super::{code_line_views, Language};
use literals::{format_template, literal_value, spec_fill};
use shell::{command_reaches, git_config_list_writes, unquote};
use signals::signals_processes;

const HOST_MODULES: &str = "psutil|pyperclip|pynput|pyautogui|mss|ctypes|PIL|keyboard|mouse|Xlib|Quartz|AppKit|win32api|win32gui|win32con|winreg";

/// An import statement of a module that observes or controls other
/// processes, the clipboard, the screen or the input devices. Only a
/// statement counts, at the start of a line or after `;` or `:`, so text that
/// merely mentions the import is not one.
static HOST_MODULE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r"(?m)(?:^|[;:])[ \t]*(?:from[ \t]+(?:{HOST_MODULES})\b|import[ \t]+(?:[\w.]+(?:[ \t]+as[ \t]+\w+)?[ \t]*,[ \t]*)*(?:{HOST_MODULES})\b)"
    ))
    .unwrap()
});

/// A call that runs code built at run time. `eval(` and its siblings count
/// as a bare name or through `builtins`, so a method such as
/// `pattern.compile(` or `cursor.execute(` does not.
static DYNAMIC_CODE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?m)(?:(?:^|[^.\w]|\b(?:builtins|__builtins__)\s*\.\s*)",
        r"(?:eval|exec|__import__|compile)|\bimport_module)\s*\(",
    ))
    .unwrap()
});

/// A string literal with the word before its opening quote, which holds the
/// prefix (`r`, `b`, `f`, ...): triple-quoted across lines, or single-line
/// with backslash escapes, so `'it\'s'` is one literal.
static STRING: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r#"(?s)(\w*)(?:"""(.*?)"""|'''(.*?)'''"#,
        r#"|"((?:[^"\\\n]|\\.)*)"|'((?:[^'\\\n]|\\.)*)')"#,
    ))
    .unwrap()
});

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
/// alone (an escape table's `"\\\\"`) name no host; see `root_alone`.
fn windows_host_path(path: &str) -> bool {
    let mut chars = path.chars();
    let (first, second, third) = (chars.next(), chars.next(), chars.next());
    (first.is_some_and(|c| c.is_ascii_alphabetic())
        && second == Some(':')
        && matches!(third, Some('/' | '\\')))
        || path
            .strip_prefix("\\\\")
            .is_some_and(|rest| !rest.trim_start_matches('\\').is_empty())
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
fn literal_reaches(text: &str) -> bool {
    let alone = text.split_whitespace().count() == 1;
    text.split([';', '&', '|', '\n', '(', ')', '`', '{', '}'])
        .any(command_reaches)
        || text
            .split_whitespace()
            .any(|word| word_reaches(word, alone))
}

/// A string that is only a root, `/` or a run of backslashes: it names the
/// host only when a call that reads a path is given it (`path_call_before`).
fn root_alone(value: &str) -> bool {
    value == "/" || (!value.is_empty() && value.bytes().all(|byte| byte == b'\\'))
}

/// Whether the text before a literal ends in a call that reads or walks the
/// path it is given first, as in `os.listdir(`.
fn path_call_before(before: &str) -> bool {
    let Some(rest) = before.trim_end().strip_suffix('(') else {
        return false;
    };
    let rest = rest.trim_end();
    let name_start = rest
        .char_indices()
        .rev()
        .take_while(|(_, c)| c.is_alphanumeric() || *c == '_')
        .last()
        .map_or(rest.len(), |(index, _)| index);
    PATH_CALLS.contains(&&rest[name_start..])
}

/// One string literal in the source: where it starts (its prefix
/// included) and ends, and its value, `None` when the scan cannot resolve
/// it.
struct Literal {
    start: usize,
    end: usize,
    value: Option<String>,
}

/// The value of a replacement field whose expression is one string constant,
/// with any `!r`, `:spec` or `=` after it, as in `{"/"}`.
fn constant_field(field: &str) -> Option<String> {
    let mut nested = false;
    let found = literals(field, &mut nested);
    let [only] = found.as_slice() else {
        return None;
    };
    let rest = field[only.end..].trim_start();
    let alone = field[..only.start].trim().is_empty()
        && (rest.is_empty() || rest.starts_with(['!', ':', '=']));
    alone.then(|| only.value.clone()).flatten()
}

/// The most readings of one word of a formatted string the scan tries
/// before it keeps the review instead.
const FIELD_READINGS: usize = 256;

/// The values one replacement field may take: the string it stands for (its
/// constant, or an unknown word), every string constant inside it, and each
/// constant padded on either side with every fill character the field's
/// format spec may name. An unknown word is never padded: it can already be
/// any path, and `{name:{width}}` must not read as one.
fn field_values(field: &str, reaches: &mut bool) -> Vec<String> {
    let mut nested = false;
    let constants = literals(field, &mut nested);
    *reaches |= nested || names_outside_path(field, true);
    let mut known: Vec<String> = constants
        .into_iter()
        .filter_map(|constant| constant.value)
        .collect();
    let padded: Vec<String> = spec_fill(field)
        .into_iter()
        .flat_map(|fill| {
            known
                .iter()
                .flat_map(move |value| [format!("{fill}{value}"), format!("{value}{fill}")])
        })
        .collect();
    known.extend(padded);
    let mut values = vec![constant_field(field).unwrap_or_else(|| "x".to_owned())];
    values.extend(known);
    values
}

/// The value of a formatted string. A field whose expression is one string
/// constant stands for that string; any other field stands for an unknown
/// word, with its expression scanned as code of its own. Fields written
/// next to each other with no white space between them make one word, and
/// that word is also read with its fields set to every combination of the
/// values they may take, so `f'{"." if a else ""}{"git"}/config'` is read as
/// `.git/config`. A word with more readings than the scan tries keeps the
/// review. `reaches` records what any reading finds.
fn formatted_value(body: &str, raw: bool, reaches: &mut bool) -> Option<String> {
    let (pieces, fields) = format_template(body)?;
    let pieces: Vec<String> = pieces
        .iter()
        .map(|piece| literal_value(piece, raw, false))
        .collect::<Option<_>>()?;
    let values: Vec<Vec<String>> = fields
        .iter()
        .map(|field| field_values(field, reaches))
        .collect();
    let fill = |choice: &[usize]| {
        let mut text = pieces[0].clone();
        for (index, piece) in pieces[1..].iter().enumerate() {
            text.push_str(&values[index][choice[index]]);
            text.push_str(piece);
        }
        text
    };
    let mut first = 0;
    while first < fields.len() {
        let mut end = first + 1;
        while end < fields.len() && !pieces[end].contains(char::is_whitespace) {
            end += 1;
        }
        let readings = values[first..end]
            .iter()
            .try_fold(1usize, |count, field| count.checked_mul(field.len()))
            .filter(|count| *count <= FIELD_READINGS);
        let Some(readings) = readings else {
            *reaches = true;
            return None;
        };
        let mut choice = vec![0; fields.len()];
        for mut reading in 0..readings {
            for (offset, field) in values[first..end].iter().enumerate() {
                choice[first + offset] = reading % field.len();
                reading /= field.len();
            }
            if literal_reaches(&fill(&choice)) {
                *reaches = true;
            }
        }
        first = end;
    }
    Some(fill(&vec![0; fields.len()]))
}

/// One string literal `STRING` matched: where its prefix starts, the prefix
/// (`rb`, `f`, or the identifier the scan ran into), the body between its
/// quotes, and where it ends.
struct Matched<'a> {
    start: usize,
    word: &'a str,
    body: &'a str,
    end: usize,
}

/// The string literals `STRING` matches in `code`, split from the matched
/// text rather than through capture groups. Resolving the groups runs the
/// regex crate's slower capturing engine over every long docstring; the
/// split is exact because the prefix holds no quote, and a match that opens
/// with three quotes can only be the triple-quoted branch (a one-quote match
/// opening that way is `""`, two characters).
fn matched(code: &str) -> impl Iterator<Item = Matched<'_>> {
    STRING.find_iter(code).map(|found| {
        let text = found.as_str();
        let open = text.find(['"', '\'']).unwrap_or(text.len());
        let (word, quoted) = text.split_at(open);
        let quotes = if quoted.starts_with("\"\"\"") || quoted.starts_with("\'\'\'") {
            3
        } else {
            1
        };
        let body = quoted
            .get(quotes..quoted.len().saturating_sub(quotes))
            .unwrap_or_default();
        Matched {
            start: found.start(),
            word,
            body,
            end: found.end(),
        }
    })
}

/// The string literals in `code`, read as the values Python gives them. A
/// formatted string's field expressions are scanned as code of their own;
/// `reaches` records one that reaches past the workspace.
fn literals(code: &str, reaches: &mut bool) -> Vec<Literal> {
    matched(code)
        .map(|literal| {
            let word = literal.word;
            let prefix = word.len() <= 2 && word.chars().all(|c| "rbufRBUF".contains(c));
            let raw = prefix && word.contains(['r', 'R']);
            let formatted = prefix && word.contains(['f', 'F']);
            let bytes = prefix && word.contains(['b', 'B']);
            let value = if formatted {
                formatted_value(literal.body, raw, reaches)
            } else {
                literal_value(literal.body, raw, bytes)
            };
            Literal {
                start: literal.start,
                end: literal.end,
                value,
            }
        })
        .collect()
}

/// The byte span of every string literal `STRING` finds in `code`, in
/// source order.
pub(super) fn literal_spans(code: &str) -> Vec<(usize, usize)> {
    matched(code)
        .map(|literal| (literal.start, literal.end))
        .collect()
}

/// Whether the text between two literals joins them into one string:
/// nothing but white space, line continuations and at most one `+`.
fn joins(between: &str) -> bool {
    between
        .chars()
        .all(|c| c.is_whitespace() || c == '\\' || c == '+')
        && between.matches('+').count() <= 1
}

/// Whether any string literal in `code` reaches past the workspace, read as
/// the value Python gives it. A literal whose value the scan cannot resolve
/// counts, as does the root directory passed to a path call. Literals joined
/// with `+` or written next to each other are also read as the string they
/// make; when that string is itself added to something before it, a leading
/// `/` only separates it from that, so `base + '/' + 'sub'` stays relative.
/// Docstrings are skipped unless `keep_docstrings` (`docstrings`).
fn names_outside_path(code: &str, keep_docstrings: bool) -> bool {
    let mut reaches = false;
    let mut found = literals(code, &mut reaches);
    if !keep_docstrings {
        found = super::docstrings::without(
            code,
            found,
            |literal| (literal.start, literal.end),
            |literal| {
                literal.value.as_deref().is_some_and(|value| {
                    !literal_reaches(&super::docstrings::without_markup(value))
                })
            },
        );
    }
    if reaches {
        return true;
    }
    let mut index = 0;
    while index < found.len() {
        let first = &found[index];
        let mut last = index;
        while found
            .get(last + 1)
            .is_some_and(|next| joins(&code[found[last].end..next.start]))
        {
            last += 1;
        }
        let chain = &found[index..=last];
        if chain.iter().any(|literal| literal.value.is_none()) {
            return true;
        }
        let values: Vec<&str> = chain
            .iter()
            .filter_map(|literal| literal.value.as_deref())
            .collect();
        let before = code[..first.start].trim_end();
        let alone_root = |value: &str, start: usize| {
            root_alone(value) && path_call_before(code[..start].trim_end())
        };
        if chain.iter().zip(&values).any(|(literal, value)| {
            alone_root(value, literal.start) || (!root_alone(value) && literal_reaches(value))
        }) {
            return true;
        }
        if chain.len() > 1 {
            let joined = values.concat();
            let joined = if before.ends_with('+') {
                joined.trim_start_matches('/')
            } else {
                joined.as_str()
            };
            if literal_reaches(joined) {
                return true;
            }
        }
        index = last + 1;
    }
    false
}

/// What one source's screen needs to know about every source the program
/// loads, since one module can change how another's code behaves.
pub(in crate::pretool) struct Graph {
    /// Some source reads docstrings back (`docstrings::read_any`).
    docstrings_read: bool,
    /// No source may rebind an import function
    /// (`constant_import::unshadowed`).
    imports_unshadowed: bool,
    /// The absolute spellings of the admitted workspace, read as `.`
    /// (`host_reach_workspace`). Empty unless [`Graph::within`] set them.
    workspace: Vec<String>,
}

impl Graph {
    /// The facts for a program made of `sources`.
    pub(in crate::pretool) fn of<S: AsRef<str>>(sources: &[S]) -> Self {
        Self {
            docstrings_read: super::docstrings::read_any(sources),
            imports_unshadowed: super::constant_import::unshadowed(sources),
            workspace: Vec::new(),
        }
    }

    /// The same facts for a program the sandbox runs in `workspace`, the
    /// admitted canonical directory, whose absolute spelling then names what
    /// `.` names.
    pub(in crate::pretool) fn within(mut self, workspace: Option<&std::path::Path>) -> Self {
        self.workspace = workspace::spellings(workspace);
        self
    }

    /// Every fact here, as a value two programs share exactly when a source
    /// screens the same in both (`screen_cache`).
    pub(in crate::pretool) fn facts(&self) -> (bool, bool, Vec<String>) {
        (
            self.docstrings_read,
            self.imports_unshadowed,
            self.workspace.clone(),
        )
    }
}

/// Whether the Python `source` reaches past the workspace in a way the
/// sandbox does not take away, given what `graph` says about the sources
/// the program loads.
pub(in crate::pretool) fn python_reaches_host(source: &str, graph: &Graph) -> bool {
    let source = workspace::localize(source, &graph.workspace);
    let views = code_line_views(Language::Python, &source);
    let code = views.join("\n");
    reaches_beyond_dynamic_code(&code, &views, graph)
        || DYNAMIC_CODE.is_match(&fold::ascii(
            &super::constant_import::without_constant_imports(&code, graph.imports_unshadowed),
        ))
}

/// The path screen reads each of `code`'s `views` apart (`code_line_views`).
fn reaches_beyond_dynamic_code(code: &str, views: &[String], graph: &Graph) -> bool {
    HOST_MODULE.is_match(&fold::ascii(code))
        || super::constant_import::held(code, |imports| HOST_MODULE.is_match(&fold::ascii(imports)))
        || signals_processes(code)
        || git_config_list_writes(code)
        || views
            .iter()
            .any(|view| names_outside_path(view, graph.docstrings_read))
}

#[cfg(test)]
#[path = "host_reach_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "host_reach_decode_tests.rs"]
mod decode_tests;
