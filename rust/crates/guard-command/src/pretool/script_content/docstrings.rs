//! Docstrings, which document code rather than name what it opens.
//!
//! The host-reach screen reads every string literal of a program fed on
//! standard input, and of the local modules it imports, as a path the
//! program might open. Libraries document themselves in reStructuredText,
//! whose directives start with a bare `..` (`.. deprecated:: 1.0`,
//! `.. [1]`), so the screen read `..` as a path climbing out of the
//! workspace and held any probe that imported such a module; the lines
//! they start often name relative files too (`.. include:: ../README.rst`).
//! The screen skips a docstring when those lines are all that reaches: a plain
//! string (no `f` prefix, whose fields would run) that is the first
//! statement of a module or of a block, alone on its line, outside any
//! bracket, holding prose (some whitespace), whose other lines reach
//! nowhere. A docstring naming an outside path anywhere else is scanned. When the program or any module it loads can read a
//! docstring back (`__doc__`, `getdoc`, a code object's constants, an
//! attribute named at run time, the `inspect`/`ast`/`pydoc` helpers, a
//! class namespace hook), nothing is skipped.

use std::sync::LazyLock;

use regex::Regex;

#[path = "docstrings_formatted.rs"]
mod formatted;
use formatted::formatted_out_of_step;

/// A statement that only copies one docstring onto another
/// (`wrapper.__doc__ = wrapped.__doc__`), possibly tidied on the way by
/// string methods whose arguments are plain literals
/// (`f.__doc__ = f.__doc__.strip()`): the value stays a docstring, unless
/// the program defines a hook that runs on assignment.
static DOC_COPY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?m)^[ \t]*[\w.]+\.__doc__[ \t]*=[ \t]*[\w.]+\.__doc__",
        r"(?:\.(?:strip|lstrip|rstrip|replace|expandtabs)\(",
        r#"[ \t]*(?:(?:'[^'\\\n]*'|"[^"\\\n]*"|\d+)[ \t]*(?:,[ \t]*)?)*\))*"#,
        r"[ \t]*$",
    ))
    .unwrap()
});

/// Code that hands back a docstring's value: by name, through a code
/// object's constants, through an attribute or namespace lookup whose name
/// the scan cannot read as plain text, through the introspection helpers
/// that return docstrings or source text (`inspect`, `ast`, `pydoc`, `help`,
/// a loader's `get_source`), or through a class namespace hook
/// (`__prepare__`, a metaclass) that receives a class body's docstring as a
/// value. `getattr`, `attrgetter` and `__setitem__` are checked apart.
static READS_DOCSTRING: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"__doc__|\bgetdoc\b|\bfunc_doc\b|\bco_consts\b|\b__code__\b|\bfunc_code\b",
        r"|\b__getattribute__\b|\b__dict__\b|\b(?:vars|globals|locals)\s*\(",
        r"|\bget_docstring\b|\bgetmembers(?:_static)?\b|\bgetsource(?:lines|file)?\b",
        r"|\bgetcomments\b|\bfindsource\b|\bgetblock\b|\bpydoc\b|\brender_doc\b|\bhelp\s*\(",
        r"|\bclassify_class_attrs\b|\bdoctest\b|\bshortDescription\b",
        r"|\bast\s*\.|\bimport\s+ast\b|\blinecache\b|\btokenize\b|\bget_source\b|\b__loader__\b",
        r"|\b__prepare__\b|\bmetaclass\b|\b__build_class__\b|\bnew_class\b|\bprepare_class\b",
    ))
    .unwrap()
});

/// An item stored into an object's namespace (`obj.__dict__[name] = value`,
/// the usual cached-property idiom): the store hands nothing back, so the
/// `__dict__` it names is not a read. The key must be a plain name or
/// attribute chain (`self.func.__name__`): a quoted, sliced or computed key
/// could hide a `]` or an `=` inside a string and pass a real read off as a
/// store, so it still counts. Only the target is set aside; the stored value
/// is still scanned, and a compound assignment (`+=`), a comparison or any
/// other mention of `__dict__` still counts. The whole target sits on one
/// line, so a read that ends one line cannot pair with a list store that
/// starts the next.
static DICT_STORE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)\b__dict__([ \t]*\[[ \t]*[\w.]+[ \t]*\][ \t]*=)([^=]|$)").unwrap()
});

/// A `__setitem__` method. It receives a class body's docstring only as the
/// namespace a metaclass's `__prepare__` hands out, or as the locals mapping
/// of code run with `exec` or `eval`; an ordinary container class that
/// defines one never sees a docstring. So it counts only beside one of those
/// ([`NAMESPACE_RUNNER`]).
static SETITEM: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\b__setitem__\b").unwrap());

/// What can run a class body or module code into a mapping of the program's
/// own: a metaclass and its `__prepare__`, the class-building helpers, and
/// `exec` or `eval` with a custom locals mapping.
static NAMESPACE_RUNNER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"\b(?:__prepare__|metaclass|__build_class__|new_class|prepare_class)\b",
        r"|(?:^|[^.\w])(?:exec|eval)\b",
    ))
    .unwrap()
});

/// A statement that sets a docstring to a computed value
/// (`f.__doc__ = dedent(template.format(name))`, `method.__doc__ = message`).
/// The store hands nothing back, so only the target is set aside: the value
/// is still scanned, and one that names `__doc__` (`f.__doc__ = g.__doc__ +
/// note`) is still a read. Like a copy, it counts when an assignment hook
/// could receive the value.
static DOC_STORE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?m)^([ \t]*[\w.]+\.)__doc__([ \t]*=)([^=]|$)").unwrap());

static GETATTR: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\bgetattr(?:_static)?\b").unwrap());

/// The one `getattr` shape whose attribute the scan can read: a direct call
/// whose name is a single plain identifier literal (`getattr(obj, 'name')`).
/// The first argument holds no quote, so a comma or bracket inside a string
/// can never pass for the end of it.
static PLAIN_GETATTR: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"^\s*\((?:[^,()'"]|\([^()'"]*\))*,\s*(?:'\w+'|"\w+")\s*[,)]"#).unwrap()
});

/// Whether `code` reads a docstring back. A `__setitem__` counts when the
/// program has a `namespace_runner`. Every mention of `getattr` counts,
/// unless it is a call with a plain identifier for the name: an alias
/// (`g = getattr`), unpacked arguments or a name built at run time could
/// all name `__doc__`.
fn reads(code: &str, namespace_runner: bool) -> bool {
    READS_DOCSTRING.is_match(code)
        || (namespace_runner && SETITEM.is_match(code))
        || GETATTR
            .find_iter(code)
            .any(|found| !PLAIN_GETATTR.is_match(&code[found.end()..]))
        || attrgetter_reads(code)
}

static ATTRGETTER: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\battrgetter\b").unwrap());

/// A direct `attrgetter` call whose names are all written out as plain
/// attribute paths with no dunder part (`attrgetter('real')`,
/// `attrgetter("a.b", 'c')`): it fetches only those attributes, so it reads
/// no docstring. Implicit concatenation (`'__d' 'oc__'`), unpacking or a name
/// built at run time does not match.
static PLAIN_ATTRGETTER: LazyLock<Regex> = LazyLock::new(|| {
    let part = r"(?:[A-Za-z]\w*|_(?:[A-Za-z0-9]\w*)?)";
    let path = format!(r"{part}(?:\.{part})*");
    let name = format!(r#"(?:'{path}'|"{path}")"#);
    Regex::new(&format!(
        r"^[ \t]*\([ \t]*{name}(?:[ \t]*,[ \t]*{name})*[ \t]*,?[ \t]*\)"
    ))
    .unwrap()
});

/// A `from operator import ...` statement: a bracketed list holding only
/// names, commas, whitespace and comments without quotes, or an unbracketed
/// list of names and commas on one line. Neither can hold a quote, so text
/// inside a string literal cannot pass for an import that reaches later code.
static OPERATOR_IMPORT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?m)^[ \t]*from[ \t]+operator[ \t]+import[ \t]*",
        r#"(?:\((?:[\w\s,]|#[^\n'"]*)*\)|[\w \t,]*)"#,
    ))
    .unwrap()
});

/// What may follow a name an import binds under its own name: a comma or the
/// closing bracket, or, in an import without brackets, the end of the line
/// or statement. Anything else (`as`, a line continuation, a comment) could
/// hide an alias, so the mention counts.
static OWN_NAME_IN_BRACKETS: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[ \t]*[,)]").unwrap());
static OWN_NAME: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[ \t]*(?:[,;\r\n]|$)").unwrap());

/// Whether `code` can read a docstring through `attrgetter`. Every mention
/// counts except a plain call ([`PLAIN_ATTRGETTER`]) and the name imported
/// from `operator` under its own name, which can then only be called as
/// written. An alias (`from operator import attrgetter as ag`,
/// `ag = attrgetter`) could be called with any name, so it counts.
fn attrgetter_reads(code: &str) -> bool {
    let imports: Vec<_> = OPERATOR_IMPORT
        .find_iter(code)
        .map(|found| (found.range(), found.as_str().contains('(')))
        .collect();
    ATTRGETTER.find_iter(code).any(|found| {
        let rest = &code[found.end()..];
        let imported = imports.iter().any(|(span, bracketed)| {
            let own = if *bracketed {
                &OWN_NAME_IN_BRACKETS
            } else {
                &OWN_NAME
            };
            span.start <= found.start() && found.end() <= span.end && own.is_match(rest)
        });
        !imported && !PLAIN_ATTRGETTER.is_match(rest)
    })
}

/// A definition that runs user code when an attribute is assigned, which
/// would see the value of a copied docstring.
static ASSIGNMENT_HOOK: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b(?:__setattr__|__set__|setter|property)\b").unwrap());

/// A bare `@property` decorator on its own line. It makes a read-only
/// attribute: assigning to it raises `AttributeError` before any user code
/// sees the value, so it is no assignment hook. Libraries use it everywhere,
/// and counting it turned every docstring copy beside it back into a read.
/// A setter (`@name.setter`, `.setter(...)`), a `property(...)` call that
/// could take a setter, an alias, a subclass or a qualified name
/// (`@enum.property`) still counts.
static READ_ONLY_PROPERTY: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?m)^[ \t]*@property[ \t]*$").unwrap());

/// A `property` call given only a getter named by one plain identifier
/// (`return property(method)`). Like a bare `@property`, it makes a read-only
/// attribute. Only a call that a `return` or a plain `name =` begins on its
/// own line is exempt (see [`PLAIN_PROPERTY_CONTEXT`]); a decorator, a
/// qualified name (`lib.property(f)`, even split by a comment), a definition
/// named `property`, a setter, a keyword or unpacked argument still counts.
static GETTER_ONLY_PROPERTY: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bproperty[ \t]*\([ \t]*[A-Za-z_]\w*[ \t]*\)").unwrap());

/// The text a getter-only `property` call may follow on its line to be
/// exempt: the line start, then `return` or one plain name and `=`. Anything
/// else (a dot, a decorator, a bracket, a comment, a continued line) keeps
/// the call counted.
static PLAIN_PROPERTY_CONTEXT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[ \t]*(?:return|[A-Za-z_]\w*[ \t]*=)[ \t]*$").unwrap());

/// `source` without the read-only properties it makes: bare `@property`
/// lines and getter-only `property(name)` calls.
fn without_read_only_properties(source: &str) -> String {
    let source = READ_ONLY_PROPERTY.replace_all(source, "");
    let mut kept = String::with_capacity(source.len());
    let mut last = 0;
    for found in GETTER_ONLY_PROPERTY.find_iter(&source) {
        let line_start = source[..found.start()].rfind('\n').map_or(0, |at| at + 1);
        let continued = source[..line_start.saturating_sub(1)].ends_with('\\');
        if !continued && PLAIN_PROPERTY_CONTEXT.is_match(&source[line_start..found.start()]) {
            kept.push_str(&source[last..found.start()]);
            last = found.end();
        }
    }
    kept.push_str(&source[last..]);
    kept
}

/// Whether any of `sources` reads docstrings back as values. Storing an item
/// into an object's `__dict__` is not a read, and copying one docstring onto
/// another or setting one to a computed value is not one either, unless some
/// source defines an assignment hook that could receive the value (a
/// read-only `@property` or getter-only `property(name)` is none). A container's `__setitem__` is a read
/// only beside a metaclass, `exec` or `eval`. Only code counts:
/// the text inside a docstring never runs, so a `# doctest: +SKIP`
/// directive or a mention of `__doc__` in one is not a read.
pub(in crate::pretool) fn read_any<S: AsRef<str>>(sources: &[S]) -> bool {
    let code: Vec<String> = sources
        .iter()
        .map(|source| {
            let code = without_comment_lines(&without_docstring_text(source.as_ref()));
            DICT_STORE
                .replace_all(&code, "namespace_store${1}${2}")
                .into_owned()
        })
        .collect();
    let hooked = code
        .iter()
        .any(|source| ASSIGNMENT_HOOK.is_match(&without_read_only_properties(source)));
    let namespace_runner = code.iter().any(|source| NAMESPACE_RUNNER.is_match(source));
    code.iter().any(|source| {
        if hooked {
            reads(source, namespace_runner)
        } else {
            let source = DOC_COPY.replace_all(source, "");
            reads(
                &DOC_STORE.replace_all(&source, "${1}doc_store${2}${3}"),
                namespace_runner,
            )
        }
    })
}

/// `code` without the lines that are only a comment: a line whose first
/// non-blank character is a `#` outside every string literal. A line that
/// starts inside a string is kept whatever it holds, since `str.format`,
/// `exec`, `timeit` and the like can turn that text into a read. A comment
/// after code on the same line stays, and lines split at a bare carriage
/// return as Python splits them.
fn without_comment_lines(code: &str) -> String {
    if formatted_out_of_step(code) {
        return code.to_owned();
    }
    let mut kept = String::with_capacity(code.len());
    let mut open = None;
    for line in code.split_inclusive(['\n', '\r']) {
        if open.is_some() || !line.trim_start().starts_with('#') {
            kept.push_str(line);
        }
        open = string_open_after(line, open);
    }
    kept
}

/// The string literal still open after `line`, given the one open before it,
/// as its quote character and whether it is triple-quoted. A backslash in a
/// string, raw or not, keeps the next character from closing it, and a `#`
/// outside a string ends the line's code.
fn string_open_after(line: &str, mut open: Option<(char, bool)>) -> Option<(char, bool)> {
    let chars: Vec<char> = line.chars().collect();
    let mut index = 0;
    while index < chars.len() {
        let character = chars[index];
        let triple = |quote: char| chars.get(index..index + 3) == Some(&[quote; 3][..]);
        match open {
            Some(_) if character == '\\' => index += 1,
            Some((quote, true)) if triple(quote) => {
                open = None;
                index += 2;
            }
            Some((quote, false)) if character == quote => open = None,
            Some(_) => {}
            None if character == '#' => break,
            None if matches!(character, '\'' | '"') => {
                let long = triple(character);
                open = Some((character, long));
                if long {
                    index += 2;
                }
            }
            None => {}
        }
        index += 1;
    }
    open
}

/// `code` with the text of its docstrings removed. Each docstring becomes an
/// empty string, so what is left is the code that runs: prose in a
/// docstring (a doctest directive, a mention of `__doc__`) cannot read
/// anything back. Where the literal scan loses track of the source, the
/// rest is kept as written, and the whole source is when the scan may split
/// literals differently from Python (`out_of_step`).
pub(super) fn without_docstring_text(code: &str) -> String {
    let spans = super::host_reach::literal_spans(code);
    if spans
        .iter()
        .any(|&(start, end)| out_of_step(&code[start..end]))
    {
        return code.to_owned();
    }
    // `without` keeps the order of `spans`, so the kept spans are a
    // subsequence of them and one pass finds the dropped ones.
    let mut kept = without(code, spans.clone(), |span| *span, |_| true)
        .into_iter()
        .peekable();
    let mut out = String::with_capacity(code.len());
    let mut at = 0;
    for span in spans {
        if kept.next_if_eq(&span).is_some() {
            continue;
        }
        let (start, end) = span;
        out.push_str(&code[at..start]);
        out.push_str("''");
        at = end;
    }
    out.push_str(&code[at..]);
    out
}

/// Whether `STRING` may have closed or opened `literal` where Python does
/// not. A backslash can keep Python's string open where the scan closes it
/// (`r"""a \""" b"""` is one string, raw or not), and a formatted string may
/// nest its own quote inside a replacement field (`f"{d["k"]}"`). Either can
/// shift every later literal, so code could pass for a docstring.
pub(super) fn out_of_step(literal: &str) -> bool {
    let body_start = literal.find(['"', '\'']).unwrap_or(0);
    let formatted = literal[..body_start].contains(['f', 'F']);
    escape_moves_end(&literal.as_bytes()[body_start..])
        || (formatted && {
            let body = literal[body_start..].replace("{{", "").replace("}}", "");
            body.matches('{').count() != body.matches('}').count()
        })
}

/// Whether a backslash makes Python end `body`, a literal from its opening
/// quote, somewhere other than where `STRING` ends it. In a one-line literal
/// `STRING` reads each backslash escape as Python does, quotes and line ends
/// included, so the two agree. A triple-quoted literal ends at the first three
/// quotes the scan meets; Python ends it there too unless an odd run of
/// backslashes comes just before them, which escapes the first quote.
/// Elsewhere in a triple-quoted string a backslash, before a line end
/// (`== \` in a doctest) or before a lone quote, cannot move its end.
fn escape_moves_end(body: &[u8]) -> bool {
    let Some(&quote) = body.first() else {
        return false;
    };
    let delimiter = [quote; 3];
    if body.len() < 6 || !body.starts_with(&delimiter) || !body.ends_with(&delimiter) {
        return false;
    }
    let text = &body[3..body.len() - 3];
    text.iter().rev().take_while(|&&byte| byte == b'\\').count() % 2 == 1
}

/// Whether `code`, a program with no other source, reads docstrings back.
#[cfg(test)]
pub(in crate::pretool) fn read(code: &str) -> bool {
    read_any(&[code])
}

/// `items` without the docstrings of `code` that `droppable` allows to go.
/// `span` gives each item's literal as a byte range of `code`, in source
/// order. The screen finds
/// literals without knowing about comments, so one may start inside a
/// comment; it is kept, and when it runs on past the comment the brackets
/// can no longer be counted, so no later string is skipped either.
pub(super) fn without<T>(
    code: &str,
    items: Vec<T>,
    span: impl Fn(&T) -> (usize, usize),
    droppable: impl Fn(&T) -> bool,
) -> Vec<T> {
    let bytes = code.as_bytes();
    let (mut at, mut depth, mut line_start, mut last) = (0usize, 0i64, true, None::<u8>);
    let mut lost = false;
    let mut kept = Vec::with_capacity(items.len());
    for item in items {
        let (start, end) = span(&item);
        lost |= start > end || end > code.len();
        if lost || start < at {
            kept.push(item);
            continue;
        }
        while at < start {
            match bytes[at] {
                b'#' => {
                    at += code[at..].find('\n').unwrap_or(code.len() - at);
                    continue;
                }
                b'\n' => line_start = last != Some(b'\\'),
                b' ' | b'\t' | b'\r' | b'\x0c' => {}
                byte => {
                    match byte {
                        b'(' | b'[' | b'{' => depth += 1,
                        b')' | b']' | b'}' => depth -= 1,
                        _ => {}
                    }
                    line_start = false;
                    last = Some(byte);
                }
            }
            at += 1;
        }
        if at > start {
            // Inside a comment.
            lost |= end > at;
            kept.push(item);
            continue;
        }
        let docstring = depth == 0
            && line_start
            && matches!(last, None | Some(b':'))
            && code[start..end]
                .trim_start_matches(['r', 'R', 'u', 'U', 'b', 'B'])
                .starts_with(['"', '\''])
            && code[start..end].contains(char::is_whitespace)
            && code[end..].split('\n').next().is_some_and(|rest| {
                let rest = rest.trim_start();
                rest.is_empty() || rest.starts_with('#')
            });
        if !docstring || !droppable(&item) {
            kept.push(item);
        }
        at = end;
        line_start = false;
        last = Some(b'"');
    }
    kept
}

/// A docstring's value without its reStructuredText explicit markup lines,
/// those whose first word is a bare `..`, for the path screen to read the
/// rest: a directive (`.. note:: see ../docs`, `.. include:: ../README.rst`),
/// a footnote or citation (`.. [1]`), a hyperlink target
/// (`.. _numeronym: http://example.com/wiki`, `.. __: ../notes.html`) or a
/// substitution (`.. |name| replace:: text`); `.. note:` loses its marker only.
pub(super) fn without_markup(value: &str) -> String {
    let one_colon = |name: &str| {
        let word = name.strip_suffix(':').unwrap_or("");
        word.starts_with(|c: char| c.is_ascii_alphabetic())
            && !word.contains(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-')
    };
    let mut kept = Vec::new();
    for line in value.split('\n') {
        let mut words = line.split_whitespace();
        match (words.next(), words.next()) {
            (Some(".."), Some(name))
                if name.ends_with("::") || name.starts_with(['[', '_', '|']) => {}
            (Some(".."), Some(name)) if one_colon(name) => {
                kept.push(line.split_once(name).map_or(line, |(_, rest)| rest));
            }
            _ => kept.push(line),
        }
    }
    kept.join("\n")
}

#[cfg(test)]
#[path = "docstrings_tests.rs"]
mod tests;
