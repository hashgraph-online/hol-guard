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
/// (`wrapper.__doc__ = wrapped.__doc__`): the value stays a docstring,
/// unless the program defines a hook that runs on assignment.
static DOC_COPY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)^[ \t]*[\w.]+\.__doc__[ \t]*=[ \t]*[\w.]+\.__doc__[ \t]*$").unwrap()
});

/// Code that hands back a docstring's value: by name, through a code
/// object's constants, through an attribute or namespace lookup whose name
/// the scan cannot read as plain text, through the introspection helpers
/// that return docstrings or source text (`inspect`, `ast`, `pydoc`, `help`,
/// a loader's `get_source`), or through a class namespace hook
/// (`__prepare__`, a metaclass) that receives a class body's docstring as a
/// value. `getattr` and a namespace's `__setitem__` are checked apart.
static READS_DOCSTRING: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"__doc__|\bgetdoc\b|\bfunc_doc\b|\bco_consts\b|\b__code__\b|\bfunc_code\b",
        r"|\b__getattribute__\b|\battrgetter\b|\b__dict__\b|\b(?:vars|globals|locals)\s*\(",
        r"|\bget_docstring\b|\bgetmembers(?:_static)?\b|\bgetsource(?:lines|file)?\b",
        r"|\bgetcomments\b|\bfindsource\b|\bgetblock\b|\bpydoc\b|\brender_doc\b|\bhelp\s*\(",
        r"|\bclassify_class_attrs\b|\bdoctest\b|\bshortDescription\b",
        r"|\bast\s*\.|\bimport\s+ast\b|\blinecache\b|\btokenize\b|\bget_source\b|\b__loader__\b",
        r"|\b__prepare__\b|\bmetaclass\b|\b__build_class__\b|\bnew_class\b|\bprepare_class\b",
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

/// A mapping method that receives each name a class body binds, docstring
/// included, when the mapping is the namespace a metaclass's `__prepare__`
/// returns.
static NAMESPACE_SETITEM: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b__setitem__\b").unwrap());

/// `setattr` and `__setattr__`, which can give a class a `__prepare__` under
/// a name built at run time that the plain-name check in
/// [`READS_DOCSTRING`] cannot see.
static SETS_ATTRIBUTE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"setattr").unwrap());

/// One open bracket while [`builds_class_at_run_time`] reads a source.
struct Bracket {
    /// The name called, when the bracket opens a call (`name(`).
    callee: Option<String>,
    /// Top-level commas seen so far.
    commas: usize,
    /// Only blanks have followed the first top-level comma.
    second_pending: bool,
    /// The second argument opens with `(`, as a bases tuple does.
    second_is_tuple: bool,
}

/// Whether `code` may create a class at run time with a namespace it names,
/// which is how a metaclass gets a `__prepare__` the plain-name check cannot
/// see: `type` called with more than one argument, any call given a name, a
/// bases tuple and a namespace (`Meta('M', (type,), ns)`), or an attribute
/// set by `setattr`. One pass reads the brackets, skipping quoted text and
/// comments; brackets that do not pair up count, since the scan has then
/// lost track of the calls.
fn builds_class_at_run_time(code: &str) -> bool {
    if SETS_ATTRIBUTE.is_match(code) {
        return true;
    }
    let bytes = code.as_bytes();
    let mut open: Vec<Bracket> = Vec::new();
    // The quote that closes the open string, and whether it is tripled.
    let mut quote = None::<(u8, bool)>;
    let mut at = 0;
    while at < bytes.len() {
        let byte = bytes[at];
        if let Some((closing, tripled)) = quote {
            if byte == b'\\' {
                at += 1;
            } else if tripled && bytes[at..].starts_with(&[closing; 3]) {
                quote = None;
                at += 2;
            } else if !tripled && (byte == closing || byte == b'\n' || byte == b'\r') {
                quote = None;
            }
            at += 1;
            continue;
        }
        if byte == b'#' {
            at += code[at..].find(['\n', '\r']).unwrap_or(code.len() - at);
            continue;
        }
        let blank = byte.is_ascii_whitespace() || byte == b'\\';
        if let Some(top) = open.last_mut() {
            if top.second_pending && !blank {
                top.second_pending = false;
                top.second_is_tuple = byte == b'(';
            }
        }
        match byte {
            b'\'' | b'"' => {
                let tripled = bytes[at..].starts_with(&[byte; 3]);
                quote = Some((byte, tripled));
                if tripled {
                    at += 2;
                }
            }
            b'(' | b'[' | b'{' => {
                let before = code[..at].trim_end();
                let name_start = before
                    .rfind(|c: char| !(c.is_alphanumeric() || c == '_'))
                    .map_or(0, |index| index + 1);
                let callee = (byte == b'(' && name_start < before.len())
                    .then(|| before[name_start..].to_owned());
                open.push(Bracket {
                    callee,
                    commas: 0,
                    second_pending: false,
                    second_is_tuple: false,
                });
            }
            b')' | b']' | b'}' => {
                let Some(closed) = open.pop() else {
                    return true;
                };
                let type_call = closed.callee.as_deref() == Some("type") && closed.commas >= 1;
                let class_call =
                    closed.callee.is_some() && closed.commas >= 2 && closed.second_is_tuple;
                if type_call || class_call {
                    return true;
                }
            }
            b',' => {
                if let Some(top) = open.last_mut() {
                    top.commas += 1;
                    if top.commas == 1 {
                        top.second_pending = true;
                    }
                }
            }
            _ => {}
        }
        at += 1;
    }
    !open.is_empty()
}

/// `code` without the lines that start with `#`. Such a line is a comment or
/// the text of a string that spans lines; Python runs neither, so a comment
/// that mentions `__doc__` or `doctest` cannot read a docstring back. Lines
/// end at a line feed or a carriage return, as Python's do.
fn without_comment_lines(code: &str) -> String {
    code.split_inclusive(['\n', '\r'])
        .filter(|line| !line.trim_start().starts_with('#'))
        .collect()
}

/// A definition that runs user code when an attribute is assigned, which
/// would see the value of a copied docstring.
static ASSIGNMENT_HOOK: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b(?:__setattr__|__set__|setter|property)\b").unwrap());

/// Whether any of `sources` reads docstrings back as values. Copying one
/// docstring onto another is not a read, unless some source defines an
/// assignment hook that could receive the copied value. Only code counts:
/// the text inside a docstring or a comment never runs, so a
/// `# doctest: +SKIP` directive or a mention of `__doc__` in one is not a
/// read. A mapping's `__setitem__`, which every dict-like class defines,
/// counts only when some source could make that mapping a class namespace
/// under a name the plain-name check cannot see.
pub(in crate::pretool) fn read_any<S: AsRef<str>>(sources: &[S]) -> bool {
    let code: Vec<String> = sources
        .iter()
        .map(|source| without_comment_lines(&without_docstring_text(source.as_ref())))
        .collect();
    let hooked = code.iter().any(|source| ASSIGNMENT_HOOK.is_match(source));
    let namespaced = code.iter().any(|source| builds_class_at_run_time(source))
        && code.iter().any(|source| NAMESPACE_SETITEM.is_match(source));
    namespaced
        || code.iter().any(|source| {
            if hooked {
                reads(source)
            } else {
                reads(&DOC_COPY.replace_all(source, ""))
            }
        })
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
        for code in [
            "print(open(f.__doc__).read())\n",
            "a.__doc__ = b.__doc__\nopen(a.__doc__)\n",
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
    fn comment_lines_are_not_reads() {
        for code in [
            "# E and F are throwback names to the dict() __doc__\nx = 1\n",
            "def f():\n    # the following works, doctest just struggles with it\n    return 1\n",
            "x = 1\r    # vars() and getattr(o, name)\r\ny = 2\n",
        ] {
            assert!(!read(code), "{code}");
        }
        for code in [
            // Python ends a line at a bare carriage return.
            "# a note\rprint(f.__doc__)\n",
            "x = 1  # a note\nprint(f.__doc__)\n",
            "x = '''\n# text\n'''\nprint(f.__doc__)\n",
        ] {
            assert!(read(code), "{code}");
        }
    }

    #[test]
    fn a_mapping_setitem_reads_only_with_a_class_built_at_run_time() {
        let mapping = concat!(
            "class OMD(dict):\n",
            "    def __setitem__(self, k, v):\n        super().__setitem__(k, v)\n",
            "    def copy(self):\n        return type(self)(self)\n",
            "    def first(self, key):\n",
            "        return isinstance(key, (str, bytes)) and type(key[0])\n",
        );
        assert!(!read(mapping));
        for builder in [
            "setattr(M, '__prep' + 'are__', classmethod(lambda c, n, b: OMD()))\n",
            "type.__setattr__(M, name, hook)\n",
            "M = type('M', (type,), ns)\n",
            "M = type(name, bases, ns)\n",
            "M = ABCMeta('M', (ABCMeta,), ns)\n",
            "M = ABCMeta(\n    'M',  # the name\n    (ABCMeta,),\n    ns,\n)\n",
            // A call the scan cannot close is read as one that builds a class.
            "M = ABCMeta('M', (ABCMeta,\n",
        ] {
            assert!(read(&format!("{mapping}{builder}")), "{builder}");
            assert!(read_any(&[mapping, builder]), "{builder}");
        }
        for plain in [
            "x = isinstance(v, (int, float))\n",
            "print(type(x), len(y))\n",
            "d = dict(a=(1, 2), b=3)\n",
            "s = '''f('M', (a,), ns'''\n",
        ] {
            assert!(!read(&format!("{mapping}{plain}")), "{plain}");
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
