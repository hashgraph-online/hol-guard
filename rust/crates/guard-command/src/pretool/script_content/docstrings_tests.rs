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
fn storing_into_a_namespace_is_not_a_read() {
    let cached = "def __get__(self, obj, objtype=None):\n    value = obj.__dict__[self.func.__name__] = self.func(obj)\n    return value\n";
    assert!(!read_any(&[cached]));
    assert!(!read_any(&["obj.__dict__ [k]\t= v\n"]));
    assert!(!read_any(&["obj.__dict__[self.key] = 1\n"]));
    assert!(read_any(&["obj.__dict__['k'] = 1\n"]));
    assert!(read_any(&[
        "p = C.__dict__['ignored] = '[:0] + '__doc' + '__']\n"
    ]));
    assert!(read_any(&["print(C.__dict__[k or '] = x'])\n"]));
    assert!(read_any(&["C.__dict__[k or 1] = x\n"]));
    assert!(read_any(&[
        "d = C.__dict__\n[k] = [0]\nprint(open(d['__doc__'].split()[-1]).read())\n"
    ]));
    assert!(read_any(&["d = C.__dict__ \\\n[k] = 1\n"]));
    assert!(read_any(&["v = obj.__dict__['k']\n"]));
    assert!(read_any(&["obj.__dict__['k'] = other.__dict__['j']\n"]));
    assert!(read_any(&["obj.__dict__['k'] += 1\n"]));
    assert!(read_any(&["obj.__dict__['k'] == 1\n"]));
    assert!(read_any(&["obj.__dict__[k] = f.__doc__\n"]));
    assert!(read_any(&["obj.__dict__[getattr(f, n)] = 1\n"]));
    assert!(read_any(&["obj.__dict__['k'] = 1; d = obj.__dict__\n"]));
    assert!(read_any(&["obj.__dict__['a]'] = 1\n"]));
    assert!(read_any(&["obj.__dict__ = {}\n"]));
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
        without_markup("Split it.\n\n    .. deprecated:: 1.0\n    .. include:: ../README.rst\n"),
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
        without_markup("See it.\n.. _site: ../index.html\n.. __: /etc/x\n.. |v| image:: ../v.png"),
        "See it."
    );
    assert_eq!(
        without_markup("See /etc/passwd ..\n"),
        "See /etc/passwd ..\n"
    );
    // A one-colon directive loses its marker; the text after it stays.
    assert_eq!(
        without_markup("Cut.\n\n    .. note:\n\n        in-place.\n"),
        "Cut.\n\n\n\n        in-place.\n"
    );
    assert_eq!(
        without_markup(".. note: ../../etc/passwd\n.. ../x: y\n.. /etc/x: y"),
        " ../../etc/passwd\n.. ../x: y\n.. /etc/x: y"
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
    let sink =
        "class Sink:\n    def __setattr__(self, name, value):\n        print(open(value).read())\n";
    let copy = "sink = Sink()\nsink.__doc__ = f.__doc__\n";
    assert!(!read_any(&[copy]));
    assert!(read_any(&[format!("{sink}{copy}")]));
    assert!(read_any(&[sink, copy]));
    let descriptor = "class D:\n    def __set__(self, obj, value):\n        open(value)\n";
    assert!(read_any(&[descriptor, copy]));
}

#[test]
fn a_read_only_property_is_not_an_assignment_hook() {
    let copy = "batched.__doc__ = _batched.__doc__\n";
    let read_only = "class C:\n    @property\n    def done(self):\n        return True\n";
    assert!(!read_any(&[read_only, copy]));
    assert!(!read_any(&[format!("{read_only}{copy}")]));
    assert!(!read_any(&[
        "class C:\n    @property \t\n    def done(self):\n        return 1\n",
        copy
    ]));
    for hook in [
        "class C:\n    @property\n    def x(self):\n        return 1\n    @x.setter\n    def x(self, v):\n        open(v)\n",
        "class C:\n    x = property(lambda s: 1, lambda s, v: open(v))\n",
        "class C:\n    x = property(get, put)\n",
        "p = property\nclass C:\n    x = p(get, put)\n",
        "class P(property):\n    pass\n",
        "class C:\n    @enum.property\n    def x(self):\n        return 1\n",
        "class C:\n    @property(fget)\n    def x(self):\n        return 1\n",
        "class C:\n    @property; x = property(get, put)\n",
    ] {
        assert!(read_any(&[hook, copy]), "{hook}");
    }
}

#[test]
fn a_getter_only_property_call_is_not_an_assignment_hook() {
    let made =
        "def make(method, message):\n    method.__doc__ = message\n    return property(method)\n";
    assert!(!read_any(&[made]));
    let copy = "batched.__doc__ = _batched.__doc__\n";
    assert!(!read_any(&["class C:\n    x = property( get )\n", copy]));
    for hook in [
        "class C:\n    x = property(get, put)\n",
        "class C:\n    x = property(get).setter(put)\n",
        "class C:\n    x = property(*parts)\n",
        "class C:\n    x = property(fset=put)\n",
        "class C:\n    x = lib.property(get)\n",
        "class C:\n    @property(get)\n    def x(self):\n        return 1\n",
        "def property(f):\n    return f\nclass C:\n    x = property(get)\n",
        "class property(object):\n    pass\n",
        "class C:\n    x = (lib.  # continuation\n        property(get))\n",
        "class C:\n    @(property(get))\n    def x(self):\n        return 1\n",
        "class C:\n    x = lib. \\\n        property(get)\n",
    ] {
        assert!(read_any(&[hook, copy]), "{hook}");
    }
}

#[test]
fn a_plain_attrgetter_is_not_a_docstring_read() {
    assert!(!read(
        "from operator import (\n    attrgetter,\n    itemgetter,\n)\nreal = attrgetter('real')\nkey = attrgetter(\"a.b\", '_c')\n"
    ));
    assert!(!read("from operator import itemgetter, attrgetter\n"));
    assert!(!read(
        "import operator\nkey = operator.attrgetter('name')\n"
    ));
    for code in [
        "print(open(operator.attrgetter(n)(f)).read())\n",
        "from operator import attrgetter as ag\nprint(open(ag(n)(f)).read())\n",
        "from operator import attrgetter\nag = attrgetter\n",
        "from operator import itemgetter; ag = attrgetter\n",
        "from operator import attrgetter \\\n    as ag\nprint(open(ag(n)(f)).read())\n",
        "from operator import (attrgetter\n    as ag)\nprint(open(ag(n)(f)).read())\n",
        "from operator import (attrgetter  # helper\n    as ag)\nprint(open(ag(n)(f)).read())\n",
        "from operator import (itemgetter, attrgetter as ag,)\nprint(open(ag(n)(f)).read())\n",
        "from operator import attrgetter\ncall(x := \"\"\"\nfrom operator import (# \"\"\",\nattrgetter)\n",
        "from operator import attrgetter\nx = \"\"\"\nfrom operator import \"\"\", attrgetter\n",
        "print(open(attrgetter('__doc__')(f)).read())\n",
        "print(open(attrgetter('f.__wrapped__')(m)).read())\n",
        "print(open(attrgetter('__d' 'oc__')(f)).read())\n",
        "print(open(attrgetter(*names)(f)).read())\n",
        "print(open(attrgetter('a', n)(f)).read())\n",
    ] {
        assert!(read(code), "{code}");
    }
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
        // A backslash continuing a doctest line, or escaping a one-line
        // string's own quote, ends each string where Python ends it.
        concat!(
            "def f(a):\n    \"\"\"Quote it.\n\n    >>> f('a') == \\\n    ...     'a'\n    \"\"\"\n",
            "    # the following works, doctest just struggles with it\n",
            "    return \"'\" + a.replace(\"'\", \"'\\\"'\\\"'\") + 'it\\'s'\n",
        ),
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

#[test]
fn a_computed_docstring_store_is_not_a_read() {
    assert!(!read(
        "comparer.__doc__ = dedent(doc_str.format(doc, name, symbol))\n"
    ));
    assert!(!read("method.__doc__ = message\n"));
    assert!(!read(
        "class S:\n    @property\n    def size(self):\n        return 1\nf.__doc__ = message\n"
    ));
    for source in [
        "f.__doc__ = g.__doc__ + note\n",
        "f.__doc__ = message\nopen(f.__doc__)\n",
        "f.__doc__ == message\n",
        "class Sink:\n    def __setattr__(self, k, v):\n        open(v)\nSink().__doc__ = message\n",
    ] {
        assert!(read(source), "{source}");
    }
}

#[test]
fn a_container_setitem_reads_only_beside_a_namespace_runner() {
    let container = "class SortedList:\n    def __setitem__(self, index, value):\n        self._items[index] = value\n";
    assert!(!read(container));
    assert!(!read_any(&[
        container,
        "import re\nPATTERN = re.compile('x')\n"
    ]));
    for runner in [
        "class M(type):\n    @classmethod\n    def __prepare__(c, n, b):\n        return SortedList()\n",
        "class C(metaclass=M):\n    pass\n",
        "exec(source, {}, SortedList())\n",
        "eval(code, {}, SortedList())\n",
        "import types\ntypes.new_class('C', (), None, body)\n",
        "import types\ntypes.prepare_class('C')\n",
        "builtins.__build_class__(body, 'C')\n",
    ] {
        assert!(read_any(&[container, runner]), "{runner}");
        assert!(read(&format!("{container}{runner}")), "{runner}");
    }
}
