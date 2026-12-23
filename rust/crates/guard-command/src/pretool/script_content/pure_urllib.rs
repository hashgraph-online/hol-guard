//! `urllib.parse` and `urllib.error` only parse strings and define
//! exceptions; they open no connection. Their names, as a module path or as
//! `from urllib import parse`, are set aside so the `urllib` client name no
//! longer reads as network use. So is a `socket` module that is used only for
//! `socket.gethostname()`, its address family constants (`AF_INET`) and its
//! address conversions (`inet_pton`), none of which opens a connection:
//! `boltons.urlutils` imports `socket` just to parse IPv6 hosts.

use std::borrow::Cow;
use std::sync::LazyLock;

use regex::Regex;

static PURE_PATH: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\burllib\.(parse|error)\b").unwrap());

/// `from urllib import parse, error as e`, also in parentheses across lines,
/// at the start of a line or after `;` or the `:` of an inline block.
static PURE_FROM: LazyLock<Regex> = LazyLock::new(|| {
    let name = r"(?:parse|error)(?:[ \t]+as[ \t]+\w+)?";
    Regex::new(&format!(
        r"(?m)((?:^|[;:])[ \t]*from[ \t]+)urllib([ \t]+import[ \t]+(?:{name}(?:[ \t]*,[ \t]*{name})*|\(\s*{name}(?:\s*,\s*{name})*\s*,?\s*\))[ \t]*(?:$|;|#))"
    ))
    .unwrap()
});

static URLLIB: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\burllib\b").unwrap());

/// A plain `import socket`, alone on its line or after `;` or the `:` of an
/// inline block, with nothing after it but `;` or a comment.
static SOCKET_IMPORT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)((?:^|[;:])[ \t]*import[ \t]+)socket([ \t]*(?:$|;|#))").unwrap()
});

/// `socket` functions that read the host name or convert an address. They
/// count only where called, so `f = socket.gethostname` still counts as an
/// ordinary use of the module.
const PURE_SOCKET_CALLS: &str = "gethostname|inet_pton|inet_ntop|inet_aton|inet_ntoa";
/// `socket` constants that name an address family.
const PURE_SOCKET_CONSTANTS: &str = "AF_INET6|AF_INET|AF_UNSPEC";

/// A call of a pure `socket` function or a family constant, as
/// `socket.<name>`, not reached through another name (`x.socket.inet_pton(`).
static SOCKET_PURE_USE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r"(^|[^\w.])socket\.((?:{PURE_SOCKET_CALLS})[ \t]*\(|(?:{PURE_SOCKET_CONSTANTS})\b)"
    ))
    .unwrap()
});

/// `from socket import inet_pton, AF_INET6`, also in parentheses across
/// lines with comments, with only pure names and no alias, at the start of a
/// line (indented in a `try:` block too) or after `;` or the `:` of an
/// inline block.
static SOCKET_PURE_FROM: LazyLock<Regex> = LazyLock::new(|| {
    let name = format!("(?:{PURE_SOCKET_CALLS}|{PURE_SOCKET_CONSTANTS})");
    // Space, line breaks and `# ...` comments inside the parentheses.
    let gap = r"(?:\s|#[^\n]*)*";
    Regex::new(&format!(
        r"(?m)((?:^|[;:])[ \t]*from[ \t]+)socket([ \t]+import[ \t]+(?:{name}(?:[ \t]*,[ \t]*{name})*|\({gap}{name}(?:{gap},{gap}{name})*{gap},?{gap}\))[ \t]*(?:$|;|#))"
    ))
    .unwrap()
});

static SOCKET: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\bsocket\b").unwrap());

/// A pure name imported by a `from socket import` line.
static PURE_NAME: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r"\b(?:{PURE_SOCKET_CALLS}|{PURE_SOCKET_CONSTANTS})\b"
    ))
    .unwrap()
});

/// A `socket` mention left anywhere, strings included, once the mentions
/// this module renames and the prose form `` `socket` `` are taken out. A
/// string handed to a runner such as `timeit` runs as code without any
/// dynamic lookup, and code can reach the module in many spellings
/// (`(socket).socket`, an attribute on the next line), so any other mention
/// keeps counting, including a name already spelled `socket_pure`.
static SOCKET_LEFT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b(?:socket|socket_pure)\b").unwrap());

/// Ways to reach a module without naming it in an import: `__import__` of
/// `urllib.parse` returns the `urllib` package itself, a module table or
/// namespace lookup can fetch `urllib.request` once another module loaded
/// it, `runpy`, `pkgutil.resolve_name` or `pydoc.locate` run or return a
/// module named by a computed string, a lookup by computed name
/// (`getattr`, `getattr_static`, `attrgetter`, `getmembers`) can fetch the
/// package from a module that holds it, and a deserializer (`pickle`,
/// `marshal`) can import any module its bytes name. Names that merely start
/// with a listed lookup (`getattr_static`, `getmembers_static`) count too.
static DYNAMIC_REACH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:import_module|importlib|runpy|pkgutil|resolve_name|pydoc|locate|getattr\w*|attrgetter|methodcaller|getmembers\w*|getmodule|inspect|operator|globals|locals|vars|modules|builtins|eval|exec|compile|pickle|cPickle|cloudpickle|dill|marshal|shelve|copyreg|joblib|ctypes|gc)\b").unwrap()
});

/// Any double-underscore name is an attribute walk (`__self__`, `__dict__`,
/// `__globals__`, `__subclasses__`) or a hook (`__import__`,
/// `__getattribute__`) unless it is one of these ordinary module and class
/// names. Listing the safe names instead of the reaching ones keeps a name
/// this list forgot on the conservative side.
const PLAIN_DUNDERS: &[&str] = &[
    "__name__",
    "__main__",
    "__file__",
    "__init__",
    "__all__",
    "__version__",
    "__doc__",
    "__future__",
    "__author__",
    "__repr__",
    "__str__",
    "__eq__",
    "__ne__",
    "__lt__",
    "__le__",
    "__gt__",
    "__ge__",
    "__hash__",
    "__len__",
    "__iter__",
    "__next__",
    "__enter__",
    "__exit__",
    "__call__",
    "__contains__",
    "__getitem__",
    "__setitem__",
    "__delitem__",
    "__post_init__",
    "__slots__",
    "__bool__",
    "__new__",
    "__del__",
    "__add__",
    "__sub__",
    "__mul__",
];

static DUNDER: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"__\w+?__").unwrap());

/// `re.compile` builds a pattern, not code, so it alone is set aside before
/// the builtin `compile` is looked for. Any other dotted `compile` still
/// counts: `print.__self__.compile` is the builtin.
static RE_COMPILE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(^|[^\w.])re\.compile\b").unwrap());

fn reaches_dynamically(code: &str) -> bool {
    DYNAMIC_REACH.is_match(&RE_COMPILE.replace_all(code, "${1}re.pattern"))
        || DUNDER
            .find_iter(code)
            .any(|name| !PLAIN_DUNDERS.contains(&name.as_str()))
}

const MAX_PASSES: usize = 8;

/// `code` with its uses of the parse-only parts of `urllib` renamed, or
/// `code` itself when any other mention of `urllib` remains or the script
/// looks modules up dynamically. Another module may load `urllib.request`
/// (`xml.sax.saxutils` does), and a script that then reaches the `urllib`
/// package gets the network without importing it.
///
/// Non-ASCII text keeps the original too: Python folds compatibility
/// spellings of identifiers (`ｇｅｔａｔｔｒ`) into the ASCII names, which the
/// patterns here would not see.
pub(super) fn set_aside(code: &str) -> Cow<'_, str> {
    if reaches_dynamically(code) {
        return code.into();
    }
    set_aside_named(code)
}

/// `code` with its uses of the parse-only parts of `urllib` renamed even
/// when the script also looks modules up dynamically, or `code` itself when
/// any other mention of `urllib` remains.
///
/// This answers a narrower question than [`set_aside`]: whether the script
/// names a network client, not whether it could reach one. A program that
/// only reaches `urllib.request` by a computed lookup gets no network in a
/// sandbox that withholds it, so deciding where such a program may run can
/// use this; deciding whether it may send what it reads cannot.
pub(super) fn set_aside_named(code: &str) -> Cow<'_, str> {
    if !code.is_ascii() {
        return code.into();
    }
    let code = set_aside_pure_socket(code);
    if !URLLIB.is_match(&code) {
        return code;
    }
    let mut renamed = code.to_string();
    // A terminating `;` belongs to one match, so a second import after it on
    // the same line is renamed by the next pass.
    for _ in 0..MAX_PASSES {
        let next = PURE_FROM.replace_all(&renamed, "${1}urllib_pure${2}");
        if next == renamed {
            break;
        }
        renamed = next.into_owned();
    }
    let renamed = PURE_PATH.replace_all(&renamed, "urllib_$1");
    if URLLIB.is_match(&renamed) {
        return code;
    }
    renamed.into_owned().into()
}

/// `code` with a `socket` module renamed when the code it runs uses it, and
/// every other mention in that code is a plain `import socket` or a
/// `from socket import` of pure names. A bare import with no such use still
/// counts as network use, as does any other mention in code: an alias, an
/// imported name outside the pure ones, or any other attribute such as
/// `socket.create_connection`. Mentions in strings and comments are not run,
/// and reaching code through a string needs a dynamic lookup, which
/// [`set_aside`] checks before this.
fn set_aside_pure_socket(code: &str) -> Cow<'_, str> {
    let Some(text) = executable_text(code) else {
        return code.into();
    };
    if SOCKET_LEFT.is_match(&strip_socket_code(code).replace("`socket`", "")) {
        return code.into();
    }
    let imports_names = SOCKET_PURE_FROM.is_match(&text);
    if imports_names && !imported_names_used(&text) {
        return code.into();
    }
    // A plain `import socket` needs a use of its own; a used `from socket
    // import` line does not vouch for it.
    if SOCKET_IMPORT.is_match(&text) && !SOCKET_PURE_USE.is_match(&text) {
        return code.into();
    }
    let imported_use = imports_names;
    if !SOCKET_PURE_USE.is_match(&text) && !imported_use {
        return code.into();
    }
    let mut renamed = code.to_owned();
    // A terminating `;` belongs to one match, as for `from urllib import`.
    for _ in 0..MAX_PASSES {
        let next = SOCKET_IMPORT.replace_all(&renamed, "${1}socket_pure${2}");
        let next = SOCKET_PURE_FROM.replace_all(&next, "${1}socket_pure${2}");
        if next == renamed {
            break;
        }
        renamed = next.into_owned();
    }
    // A match takes the character before `socket`, which may be the `(` that
    // ended the previous call (`f(socket.AF_INET6)`), so each pass renames
    // what the last one skipped.
    for _ in 0..MAX_PASSES {
        let next = SOCKET_PURE_USE.replace_all(&renamed, "${1}socket_pure.${2}");
        if next == renamed {
            break;
        }
        renamed = next.into_owned();
    }
    match executable_text(&renamed) {
        Some(left) if !SOCKET.is_match(&left) => renamed.into(),
        _ => code.into(),
    }
}

/// `code` with the `socket` mentions this module renames removed, so what
/// [`SOCKET_LEFT`] finds is a mention left over: in a string a runner
/// executes, or in code.
fn strip_socket_code(code: &str) -> String {
    let mut out = code.to_owned();
    for _ in 0..MAX_PASSES {
        let next = SOCKET_IMPORT.replace_all(&out, "${1}${2}");
        let next = SOCKET_PURE_FROM.replace_all(&next, "${1}${2}");
        let next = SOCKET_PURE_USE.replace_all(&next, "${1}${2}");
        if next == out {
            break;
        }
        out = next.into_owned();
    }
    out
}

/// Every name a `from socket import` line in `text` brings in is used, and
/// a function among them only where it is called (`def` of a fallback with
/// the same name counts as a call shape too). An unused name, or a function
/// passed around as a value (`callback = inet_ntoa`), keeps the import
/// counting as network use.
fn imported_names_used(text: &str) -> bool {
    let rest = SOCKET_PURE_FROM.replace_all(text, "");
    SOCKET_PURE_FROM.find_iter(text).all(|line| {
        PURE_NAME
            .find_iter(&line.as_str()[line.as_str().find("import").unwrap_or(0)..])
            .all(|name| name_used(&rest, name.as_str()))
    })
}

fn name_used(rest: &str, name: &str) -> bool {
    let mention = Regex::new(&format!(r"(?:^|[^\w.]){name}\b")).unwrap();
    let mentions = mention.find_iter(rest).count();
    if !PURE_SOCKET_CALLS.split('|').any(|call| call == name) {
        return mentions > 0;
    }
    let call = Regex::new(&format!(r"(?:^|[^\w.]){name}[ \t]*\(")).unwrap();
    mentions > 0 && call.find_iter(rest).count() == mentions
}

#[cfg(test)]
#[path = "pure_urllib_tests.rs"]
mod tests;

/// ASCII `code` with the text of string literals and comments blanked, so a
/// pattern found in the result is in code the program runs. The fields of an
/// f-string (`f"{socket.gethostname()}"`) stay, since they are code. A field
/// holding a quote or a backslash is not read: there is no text then, and the
/// caller keeps every `socket` mention as it was.
fn executable_text(code: &str) -> Option<String> {
    let bytes = code.as_bytes();
    let mut out = bytes.to_vec();
    let mut at = 0;
    while at < bytes.len() {
        match bytes[at] {
            b'#' => {
                while at < bytes.len() && bytes[at] != b'\n' {
                    out[at] = b' ';
                    at += 1;
                }
            }
            quote @ (b'\'' | b'"') => {
                let formatted = f_string_prefix(&code[..at]);
                let triple = bytes[at..].starts_with(&[quote; 3]);
                let width = if triple { 3 } else { 1 };
                at += width;
                // Open braces inside the current f-string field; 0 is literal text.
                let mut field = 0_usize;
                while at < bytes.len() {
                    let byte = bytes[at];
                    if field > 0 && matches!(byte, b'\'' | b'"' | b'\\') {
                        return None;
                    }
                    if byte == b'\\' && field == 0 {
                        out[at] = b' ';
                        if at + 1 < bytes.len() {
                            out[at + 1] = b' ';
                        }
                        at += 2;
                        continue;
                    }
                    if byte == quote && (!triple || bytes[at..].starts_with(&[quote; 3])) {
                        at += width;
                        break;
                    }
                    if !triple && byte == b'\n' {
                        break;
                    }
                    if formatted && byte == b'{' && field == 0 {
                        if bytes.get(at + 1) == Some(&b'{') {
                            out[at] = b' ';
                            out[at + 1] = b' ';
                            at += 2;
                            continue;
                        }
                        field = 1;
                    } else if field > 0 && byte == b'{' {
                        field += 1;
                    } else if field > 0 && byte == b'}' {
                        field -= 1;
                    } else if field == 0 && byte != b'\n' {
                        out[at] = b' ';
                    }
                    at += 1;
                }
            }
            _ => at += 1,
        }
    }
    String::from_utf8(out).ok()
}

/// Whether the text before a quote ends in an f-string prefix (`f`, `rf`,
/// `fr` in any case) that is a whole word, not the end of a name like `elif`.
fn f_string_prefix(before: &str) -> bool {
    let word = before
        .bytes()
        .rev()
        .take_while(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
        .count();
    let prefix = before[before.len() - word..].to_ascii_lowercase();
    matches!(prefix.as_str(), "f" | "rf" | "fr")
}
