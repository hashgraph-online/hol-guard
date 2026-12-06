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
/// (`__prepare__`, `__setitem__`, a metaclass) that receives a class body's
/// docstring as a value. `getattr` is checked apart.
static READS_DOCSTRING: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"__doc__|\bgetdoc\b|\bfunc_doc\b|\bco_consts\b|\b__code__\b|\bfunc_code\b",
        r"|\b__getattribute__\b|\battrgetter\b|\b__dict__\b|\b(?:vars|globals|locals)\s*\(",
        r"|\bget_docstring\b|\bgetmembers(?:_static)?\b|\bgetsource(?:lines|file)?\b",
        r"|\bgetcomments\b|\bfindsource\b|\bgetblock\b|\bpydoc\b|\brender_doc\b|\bhelp\s*\(",
        r"|\bclassify_class_attrs\b|\bdoctest\b|\bshortDescription\b",
        r"|\bast\s*\.|\bimport\s+ast\b|\blinecache\b|\btokenize\b|\bget_source\b|\b__loader__\b",
        r"|\b__prepare__\b|\b__setitem__\b|\bmetaclass\b|\b__build_class__\b|\bnew_class\b",
    ))
    .unwrap()
});

static GETATTR: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\bgetattr(?:_static)?\b").unwrap());

/// The one `getattr` shape whose attribute the scan can read: a direct call
/// whose name is a single plain identifier literal (`getattr(obj, 'name')`).
/// The first argument holds no quote, so a comma or bracket inside a string
/// can never pass for the end of it.
static PLAIN_GETATTR: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"^\s*\((?:[^,()'"]|\([^()'"]*\))*,\s*(?:'\w+'|"\w+")\s*[,)]"#).unwrap()
});

/// Whether `code` reads a docstring back. Every mention of `getattr` counts,
/// unless it is a call with a plain identifier for the name: an alias
/// (`g = getattr`), unpacked arguments or a name built at run time could
/// all name `__doc__`.
fn reads(code: &str) -> bool {
    READS_DOCSTRING.is_match(code)
        || GETATTR
            .find_iter(code)
            .any(|found| !PLAIN_GETATTR.is_match(&code[found.end()..]))
}

/// A definition that runs user code when an attribute is assigned, which
/// would see the value of a copied docstring.
static ASSIGNMENT_HOOK: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b(?:__setattr__|__set__|setter|property)\b").unwrap());

/// Whether any of `sources` reads docstrings back as values. Copying one
/// docstring onto another is not a read, unless some source defines an
/// assignment hook that could receive the copied value. Only code counts:
/// the text inside a docstring never runs, so a `# doctest: +SKIP`
/// directive or a mention of `__doc__` in one is not a read.
pub(in crate::pretool) fn read_any<S: AsRef<str>>(sources: &[S]) -> bool {
    let code: Vec<String> = sources
        .iter()
        .map(|source| without_comment_lines(&without_docstring_text(source.as_ref())))
        .collect();
    let hooked = code.iter().any(|source| ASSIGNMENT_HOOK.is_match(source));
    code.iter().any(|source| {
        if hooked {
            reads(source)
        } else {
            reads(&DOC_COPY.replace_all(source, ""))
        }
    })
}

/// A formatted or template string prefix (`f'`, `rf"`, `t'`). Since Python
/// 3.12 a replacement field may nest the string's own quotes and span lines,
/// which the line scan below cannot follow, so a source holding such a field
/// keeps every line (`formatted_out_of_step`).
static FORMATTED: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"\b(?:[fFtT][rRbB]?|[rRbB][fFtT])['"]"#).unwrap());

/// Whether some formatted string in `code` may end somewhere other than where
/// the line scan ends it: a replacement field that spans a line, holds the
/// string's own quote, holds a comment, or holds a string the scan cannot
/// close on the same line; or a formatted string left open. A field holding
/// a one-line string in the other quote (`f'{x if y else " "}'`) stays in
/// step: the line scan reads the whole thing as one string, as Python does.
fn formatted_out_of_step(code: &str) -> bool {
    let bytes = code.as_bytes();
    let triple_at = |index: usize, quote: u8| bytes.get(index..index + 3) == Some(&[quote; 3][..]);
    FORMATTED.find_iter(code).any(|found| {
        let quote = bytes[found.end() - 1];
        let triple = triple_at(found.end() - 1, quote);
        let mut index = found.end() + if triple { 2 } else { 0 };
        let mut depth = 0usize;
        loop {
            let Some(&byte) = bytes.get(index) else {
                return true;
            };
            if depth == 0 {
                match byte {
                    b'\\' => index += 1,
                    _ if byte == quote && (!triple || triple_at(index, quote)) => return false,
                    b'\n' | b'\r' if !triple => return true,
                    b'{' if bytes.get(index + 1) == Some(&b'{') => index += 1,
                    b'{' => depth = 1,
                    _ => {}
                }
            } else {
                match byte {
                    b'\n' | b'\r' | b'#' => return true,
                    _ if byte == quote => return true,
                    b'\'' | b'"' => {
                        if triple_at(index, byte) {
                            return true;
                        }
                        index += 1;
                        loop {
                            match bytes.get(index) {
                                None | Some(b'\n' | b'\r') => return true,
                                Some(b'\\') => index += 1,
                                Some(&inner) if inner == byte => break,
                                Some(_) => {}
                            }
                            index += 1;
                        }
                    }
                    b'{' => depth += 1,
                    b'}' => depth -= 1,
                    _ => {}
                }
            }
            index += 1;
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
fn without_docstring_text(code: &str) -> String {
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
/// not. The scan ends a literal at the first matching quote, but Python
/// skips a quote or line end after a backslash, raw strings included
/// (`r"""a \""" b"""` is one string), and a formatted string may nest its
/// own quote inside a replacement field (`f"{d["k"]}"`). Either can shift
/// every later literal, so code could pass for a docstring.
fn out_of_step(literal: &str) -> bool {
    let escaped = literal
        .as_bytes()
        .windows(2)
        .any(|pair| pair[0] == b'\\' && matches!(pair[1], b'"' | b'\'' | b'\n' | b'\r'));
    let body_start = literal.find(['"', '\'']).unwrap_or(0);
    let formatted = literal[..body_start].contains(['f', 'F']);
    escaped
        || (formatted && {
            let body = literal[body_start..].replace("{{", "").replace("}}", "");
            body.matches('{').count() != body.matches('}').count()
        })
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
/// substitution definition (`.. |name| replace:: text`).
pub(super) fn without_markup(value: &str) -> String {
    value
        .split('\n')
        .filter(|line| {
            let mut words = line.split_whitespace();
            if words.next() != Some("..") {
                return true;
            }
            match words.next() {
                Some(directive) => {
                    !directive.ends_with("::") && !directive.starts_with(['[', '_', '|'])
                }
                None => true,
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

#[cfg(test)]
mod tests {
    use super::{read, read_any, without};

    #[test]
    fn comment_lines_are_not_reads() {
        assert!(!read_any(&["# doctest just struggles with it\nx = 1\n"]));
        assert!(!read_any(&["    # the dict() __doc__ form\nx = 1\n"]));
        assert!(read_any(&["x = 1  # __doc__\n"]));
        assert!(read_any(&["# note\rprint(f.__doc__)\n"]));
        assert!(read_any(&["x = '''\n# '''; print(f.__doc__)\n"]));
        assert!(read_any(&["x = \"\"\"\n#\"\"\" ; v = C.__doc__\n"]));
        assert!(read_any(&["x = 'a\\\n# __doc__'\n"]));
        assert!(read_any(&[
            "s = '''\n# __doc__\n'''\nexec(s.replace('#', ''))\n"
        ]));
        assert!(read_any(&["x = f'''\n# {f.__doc__}\n'''\n"]));
        assert!(read_any(&[
            "def f():\n    \"\"\"x\"\"\"\np = '''\n# {0.__doc__}\n'''.format(f)\n"
        ]));
        assert!(read_any(&["timeit.timeit('''\n# __doc__\n''')\n"]));
        assert!(!read_any(&["# don't read __doc__ here\nx = 1\n"]));
        assert!(!read_any(&["x = '#'\n# \"__doc__\" is fine\ny = 2\n"]));
        assert!(read_any(&["x = Rf\"\"\"\n# {C.__doc__}\n\"\"\"\n"]));
        assert!(read_any(&["x = t'''\n# {f.__doc__}\n'''\n"]));
    }

    #[test]
    fn simple_formatted_strings_keep_comment_lines_out() {
        // One-line fields, including ones holding the other quote, leave the
        // line scan in step, so a comment that names a reader is still prose.
        for code in [
            "def g(a):\n    return f'{a} x'\n# doctest just struggles with it\n",
            "s = f'{d if o else \" \"}{c} {i[-1]}'\n# use getattr here\n",
            "s = f\"{{literal}} {x!r:>{w}}\"\n# __doc__ is fine in prose\n",
            "s = f'''\n{a}\n'''\n# __dict__ in a comment\n",
        ] {
            assert!(!read_any(&[code]), "{code}");
        }
        // Fields the line scan cannot follow keep every line, as before.
        for code in [
            "s = f'{d['k']}'\n# __doc__\n",
            "s = f'{\n  a\n}'\n# __doc__\n",
            "s = f'{a # c\n}'\n# __doc__\n",
            "s = f'{\"\"\"x\"\"\"}'\n# __doc__\n",
            "s = f'{\"open}'\n# __doc__\n",
            "s = f'open\n# __doc__\n",
            "s = f'''{a}\n# {f.__doc__}\n'''\n",
        ] {
            assert!(read_any(&[code]), "{code}");
        }
    }

    fn strings(code: &str) -> Vec<String> {
        let spans: Vec<(usize, usize)> =
            regex::Regex::new(r#"(?s)\w*(?:"""(.*?)"""|'''(.*?)'''|"[^"\n]*"|'[^'\n]*')"#)
                .unwrap()
                .find_iter(code)
                .map(|found| (found.start(), found.end()))
                .collect();
        without(code, spans, |span| *span, |_| true)
            .into_iter()
            .map(|(start, end)| code[start..end].to_owned())
            .collect()
    }

    #[test]
    fn docstrings_are_skipped() {
        for code in [
            "\"\"\"Module.\n\n.. [1] see the docs\n\"\"\"\nimport json\n",
            "def f():\n    \"\"\"Wrap it.\n\n    .. deprecated:: 11.0\n    \"\"\"\n    return 1\n",
            "class A:\n    r'''Raw ../doc'''  # note\n",
            "def f(\n    a,  # (\n):\n    '.. note'\n",
            "x = 1  # (\"a\" b)\n\ndef f():\n    '.. note'\n",
        ] {
            let found = strings(code);
            assert!(
                !found.iter().any(|found| found.contains("..")),
                "{code}: {found:?}"
            );
        }
    }

    #[test]
    fn strings_the_program_uses_are_kept() {
        for (code, kept) in [
            ("def f():\n    return '..'\n", "'..'"),
            ("x = (\n    '/etc/passwd'\n)\n", "'/etc/passwd'"),
            ("open(  # )\n    '/etc/passwd'\n)\n", "'/etc/passwd'"),
            ("if x:\n    f'{open(\"/etc/passwd\")}'\n", "\"/etc/passwd\""),
            ("def f():\n    '/etc/passwd'.join(x)\n", "'/etc/passwd'"),
            ("def f():\n    pass\n'/etc/passwd'\n", "'/etc/passwd'"),
            ("x = \\\n    '/etc/passwd'\n", "'/etc/passwd'"),
            ("d = {'k':\n    '/etc/passwd'}\n", "'/etc/passwd'"),
            ("if x: '/etc/passwd'\n", "'/etc/passwd'"),
            ("def f():\n    '../secret.txt'\n", "'../secret.txt'"),
            ("def f():\n    \"\"\"~/.ssh/id_rsa\"\"\"\n", "~/.ssh/id_rsa"),
            (
                "# say \"\"\" here\nx = 1\n\"\"\"\ndef f():\n    '/etc/passwd'\n",
                "'/etc/passwd'",
            ),
        ] {
            assert!(
                strings(code)
                    .iter()
                    .any(|found| found.contains(kept.trim_matches(['\'', '"']))),
                "{code}: {:?}",
                strings(code)
            );
        }
    }

    #[test]
    fn only_markup_lines_are_set_aside() {
        use super::without_markup;
        assert_eq!(
            without_markup(
                "Split it.\n\n    .. deprecated:: 1.0\n    .. include:: ../README.rst\n"
            ),
            "Split it.\n\n"
        );
        assert_eq!(
            without_markup("../sample file.txt\n.. note:: x"),
            "../sample file.txt"
        );
        assert_eq!(
            without_markup(".. ../sample.txt\n.. note:: x"),
            ".. ../sample.txt"
        );
        assert_eq!(
            without_markup(
                "See it.\n.. _site: ../index.html\n.. __: /etc/x\n.. |v| image:: ../v.png"
            ),
            "See it."
        );
        assert_eq!(
            without_markup("See /etc/passwd ..\n"),
            "See /etc/passwd ..\n"
        );
    }

    #[test]
    fn copying_a_docstring_is_not_reading_it() {
        assert!(!read("wrapper.__doc__ = _wrapped.__doc__\n"));
        assert!(!read("first.__doc__ = first.__doc__.strip()\n"));
        assert!(!read(
            "f.__doc__ = g.__doc__.replace('(x)', \"y\").rstrip()\n"
        ));
        for code in [
            "print(open(f.__doc__).read())\n",
            "a.__doc__ = b.__doc__\nopen(a.__doc__)\n",
            "f.__doc__ = f.__doc__.strip()\nos.listdir(f.__doc__.split()[0])\n",
            "f.__doc__ = f.__doc__.split()[0]\n",
            "f.__doc__ = f.__doc__.replace(x, y)\n",
            "f.__doc__ = f.__doc__.strip(); open(f.__doc__)\n",
            "f.__doc__ = f.__doc__.strip() + open(f.__doc__).read()\n",
            "import inspect\ninspect.getdoc(f)\n",
            "print(open(f.__code__.co_consts[0]).read())\n",
            "print(open(getattr(f, '__d' 'oc__')).read())\n",
            "print(open(getattr(f, '__d' + 'oc__')).read())\n",
            "print(open(getattr(f, name)).read())\n",
            "print(open(object.__getattribute__(f, n)).read())\n",
            "print(open(operator.attrgetter(n)(f)).read())\n",
            "print(open(vars(C)[n]).read())\n",
            "a = (f, '__d' 'oc__')\nprint(open(getattr(*a)).read())\n",
            "g = getattr\nprint(open(g(f, n)).read())\n",
            "print(open(getattr(list((f,))[0], n)).read())\n",
            "import ast, inspect, m\nprint(open(ast.get_docstring(ast.parse(inspect.getsource(m)))).read())\n",
            "from inspect import getmembers\nfor _, v in getmembers(m): open(str(v))\n",
            "import pydoc, m\nprint(open(pydoc.render_doc(m).split()[3]).read())\n",
            "with redirect_stdout(b):\n    help(m)\n",
            "print(open(m.__loader__.get_source('m').split()[1]).read())\n",
            "class N(dict):\n    def __setitem__(self, k, v):\n        open(v)\nclass M(type):\n    @classmethod\n    def __prepare__(c, n, b):\n        return N()\n",
            "class C(metaclass=M):\n    \"\"\"../secret.txt documentation\"\"\"\n",
            "from inspect import classify_class_attrs\nv = [a.object for a in classify_class_attrs(C)]\n",
            "import doctest\nv = doctest.DocTestFinder().find(f)[0].docstring\n",
            "class T(unittest.TestCase):\n    def test_a(self):\n        print(self.shortDescription())\n",
            "print(open(getattr(f if \", 'name')\" else f, name)).read())\n",
        ] {
            assert!(read(code), "{code}");
        }
        for code in [
            "x = getattr(obj, 'name')\n",
            "x = getattr(obj, \"name\", None)\n",
            "x = getattr(load(a, b), 'name')\n",
        ] {
            assert!(!read(code), "{code}");
        }
    }

    #[test]
    fn a_copy_into_an_assignment_hook_is_a_read() {
        let sink = "class Sink:\n    def __setattr__(self, name, value):\n        print(open(value).read())\n";
        let copy = "sink = Sink()\nsink.__doc__ = f.__doc__\n";
        assert!(!read_any(&[copy]));
        assert!(read_any(&[format!("{sink}{copy}")]));
        assert!(read_any(&[sink, copy]));
        let descriptor = "class D:\n    def __set__(self, obj, value):\n        open(value)\n";
        assert!(read_any(&[descriptor, copy]));
    }

    #[test]
    fn docstring_text_is_not_a_read() {
        for code in [
            concat!(
                "\"\"\"Recipes.\n\n.. [1] https://docs.python.org/3/library/itertools.html\n\"\"\"\n\n",
                "def take(n, it):\n    \"\"\"Return n items.\n\n",
                "        >>> take(6, repeat(1))  # doctest:+SKIP\n    \"\"\"\n    return list(it)[:n]\n",
            ),
            "class A:\n    '''Set __doc__ or call help() on it.'''\n    x = 1\n",
            "def f():\n    r\"\"\"Uses vars( and getattr(o, name).\"\"\"\n    return 2\n",
            // Escapes that cannot end a string, and balanced fields.
            "def f(n):\n    \"\"\"Join with '\\n'.\n\n    >>> f(1)  # doctest: +SKIP\n    \"\"\"\n    return f\"{n}\"\n",
        ] {
            assert!(!read(code), "{code}");
        }
    }

    #[test]
    fn code_beside_docstrings_still_reads() {
        for code in [
            "\"\"\"Module doc.\"\"\"\nimport doctest\ndoctest.testmod()\n",
            "def f():\n    \"\"\"Doc text.\"\"\"\nprint(f.__doc__)\n",
            "def f():\n    \"\"\"Doc text.\"\"\"\nv = getattr(f, name)\n",
            "x = ('''a doctest here''')\n",
            "def f():\n    \"\"\"Doc text.\"\"\"; print(f.__doc__)\n",
            "def f():\n    \"\"\"Doc text.\"\"\"\n    return help(f)\n",
            // An escaped quote keeps Python's string open where the scan
            // closes it, so later code could pass for a docstring.
            concat!(
                "\"\"\"Recipes.\n.. [1] ../../../../etc/passwd\n\"\"\"\n",
                "def f():\n    \"\"\"a \\\"\"\"\nif x:\n\"\"\"\n",
                "open(__doc__.split()[-1])\n# \"\"\"\n",
            ),
            concat!(
                "\"\"\".. note:: ../../../../etc/passwd\"\"\"\ndef probe():\n",
                "    r\"\"\"Text \\\"\"\"\n    label:\n    \"\"\"\n",
                "    open(__doc__.split()[-1]).read()\n    \"\"\"\n    tail\n    \"\"\"\nprobe()\n",
            ),
            // A replacement field that nests the same quote.
            concat!(
                "x = f\"{d[\"k\"]}\"\ndef f():\n    \"\"\"\n",
                "print(f.__doc__)\n\"\"\"\n",
            ),
        ] {
            assert!(read(code), "{code}");
        }
    }
}
