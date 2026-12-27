"""A local library whose docstrings carry reStructuredText markup."""

from __future__ import annotations

# Many libraries document themselves in reStructuredText and tidy their own
# docstrings (`func.__doc__ = func.__doc__.strip()`). Guard used to count that
# as reading a docstring back, so markup such as `.. note::` and
# `.. [1] https://...` was screened as a string, where `..` looks like a path
# out of the workspace. Tidying a docstring keeps it a docstring, so a heredoc
# that only imports the library runs in the workspace sandbox.
DOCSTRING_MODULE_CASE = "omp-native-shell-python-heredoc-imports-a-documented-library"
DOCSTRING_MODULE_PATH = "listrecipes/__init__.py"
DOCSTRING_MODULE = (
    '"""Small list helpers.\n\n'
    ".. note:: Adapted from the itertools recipes [1]_.\n\n"
    '.. [1] https://docs.python.org/3/library/itertools.html#itertools-recipes\n"""\n\n\n'
    "def first(items):\n"
    '    """Return the first item.\n\n'
    "    .. note:: An empty sequence raises IndexError.\n"
    '    """\n'
    "    return items[0]\n\n\n"
    "first.__doc__ = first.__doc__.strip()\n"
)

# A library that formats with f-strings and mentions doctest in a comment.
# Guard kept every line of any source holding an f-string, so the comment
# counted as reading docstrings back, and the `.. note::` markup was then
# screened as a path out of the workspace. One-line f-strings leave the
# comment scan in step, so the comment stays prose.
FORMATTED_MODULE_CASE = "omp-native-shell-python-heredoc-imports-a-library-with-f-strings"
FORMATTED_MODULE_PATH = "textlabels/__init__.py"
FORMATTED_MODULE = (
    '"""Small label helpers.\n\n'
    ".. note:: Labels are joined with a single space.\n"
    '"""\n\n\n'
    "def label(name, count):\n"
    '    """Return a label such as ``apples (3)``.\n\n'
    "    .. note:: Counts are not pluralised.\n"
    '    """\n'
    "    # the doctest runner trips on the parenthesis, so no example here\n"
    "    return f'{name} ({count if count else \" \"})'\n"
)

# The cached-property idiom stores the computed value into the instance's
# namespace (`obj.__dict__[name] = value`). Guard used to count any mention of
# `__dict__` as reading a docstring back, so the same markup was screened
# again. A store hands nothing back, so this library also runs in the
# workspace sandbox.
CACHED_MODULE_CASE = "omp-native-shell-python-heredoc-imports-a-library-with-a-cached-attribute"
CACHED_MODULE_PATH = "cacherecipes/__init__.py"
CACHED_MODULE = (
    '"""Small caching helpers.\n\n'
    ".. note:: Values are computed once per instance.\n\n"
    '.. _caching: https://docs.python.org/3/library/functools.html\n"""\n\n\n'
    "class cached_attribute:\n"
    '    """Compute an attribute once and keep it on the instance.\n\n'
    "    .. note:: The function is called on first access only.\n"
    '    """\n\n'
    "    def __init__(self, func):\n"
    "        self.func = func\n\n"
    "    def __get__(self, obj, objtype=None):\n"
    "        if obj is None:\n"
    "            return self\n"
    "        value = obj.__dict__[self.func.__name__] = self.func(obj)\n"
    "        return value\n"
)

# A library that copies one function's docstring onto another
# (`batched.__doc__ = _batched.__doc__`) and has a class with a bare
# `@property`, a container `__setitem__` and a docstring set to a computed
# value. Guard used to count the read-only property as an assignment hook, the
# `__setitem__` as a class namespace hook and the store as a read, which
# turned the docstring copy into a read and screened the markup again. None of
# them can hand a docstring back, so this library also runs in the workspace
# sandbox.
PROPERTY_MODULE_CASE = "omp-native-shell-python-heredoc-imports-a-library-with-a-read-only-property"
PROPERTY_MODULE_PATH = "proprecipes/__init__.py"
PROPERTY_MODULE = (
    '"""Small iteration helpers.\n\n'
    ".. note:: Every helper returns an iterator.\n\n"
    '.. _itertools: https://docs.python.org/3/library/itertools.html\n"""\n\n\n'
    "def _batched(iterable, n):\n"
    '    """Batch data into tuples of length *n*.\n\n'
    "    .. note:: The last batch may be shorter.\n"
    '    """\n'
    "    items = list(iterable)\n"
    "    return iter([tuple(items[i : i + n]) for i in range(0, len(items), n)])\n\n\n"
    "def batched(iterable, n):\n"
    "    return _batched(iterable, n)\n\n\n"
    "batched.__doc__ = _batched.__doc__\n\n\n"
    "class Window:\n"
    '    """A fixed-size view over a sequence."""\n\n'
    "    def __init__(self, size):\n"
    "        self._size = size\n\n"
    "    @property\n"
    "    def size(self):\n"
    "        return self._size\n\n"
    "    def __setitem__(self, index, value):\n"
    "        self._items[index] = value\n\n\n"
    "def _make_comparer(name, symbol):\n"
    "    def comparer(self, other):\n"
    "        return self._size == other\n\n"
    "    comparer.__doc__ = 'Return true if the size is {0} other.'.format(symbol)\n"
    "    return comparer\n"
)

# A library with a size-unit tuple (`'K', 'T', 'P'`), a tab literal (`"\\t"`),
# a shell-quoting helper whose one-line string escapes its own quote, and a
# doctest continued with a backslash, beside a comment that mentions doctest.
# Guard used to read the `T'` and `t"` as formatted-string prefixes and each
# backslash as a quote the scan might misplace, so it kept the comment as code,
# took it for a docstring read and screened the markup again. Python ends every
# one of these strings where the scan does, so this library also runs in the
# workspace sandbox.
QUOTING_MODULE_CASE = "omp-native-shell-python-heredoc-imports-a-library-with-escaped-quotes"
QUOTING_MODULE_PATH = "quoterecipes/__init__.py"
QUOTING_MODULE = (
    '"""Small text helpers.\n\n'
    ".. note:: Every helper returns a new string.\n\n"
    '.. _shlex: https://docs.python.org/3/library/shlex.html\n"""\n\n'
    "UNITS = ('B', 'K', 'M', 'G', 'T', 'P')\n\n\n"
    "def slugify(text):\n"
    '    """Turn text into a slug.\n\n'
    "    .. note:: Runs of spaces become one underscore.\n\n"
    "    >>> slugify('Hello  world') == \\\n"
    "    ...     'hello_world'\n"
    "    True\n"
    '    """\n'
    "    return '_'.join(text.lower().split())\n\n\n"
    "def quote(arg):\n"
    "    # the following works, doctest just struggles with it\n"
    '    if (" " in arg) or ("\\t" in arg):\n'
    '        return "\'" + arg.replace("\'", "\'\\"\'\\"\'") + "\'"\n'
    "    return arg\n"
)

# A package whose docstrings hold non-ASCII text (an em dash, an arrow, an
# accented word), imported by inline Python in a two-step chain. Guard's
# network and credential screens used Unicode word boundaries, which send any
# text holding a non-ASCII byte to the regex crate's slow engine; the many
# screening passes of one hook then ran out its deadline under load and held
# the chain for review instead of running it in the workspace sandbox.
NON_ASCII_MODULE_CASE = "omp-native-shell-python-inline-chain-imports-a-non-ascii-package"
NON_ASCII_MODULE_PATH = "textkit/__init__.py"
NON_ASCII_MODULE = (
    '"""Text helpers \u2014 na\u00efve splitting \u2192 see the docs."""\n\n\n'
    "def words(text):\n"
    '    """Split ``text`` on whitespace\u2026 caf\u00e9 stays one word."""\n'
    "    return text.split()\n\n\n"
    "VALUE = 1\n"
)

# A library that builds read-only properties with `property(method)` after
# setting the getter's docstring, and fetches a plain attribute with
# `attrgetter('real')` imported from `operator`. Guard counted the
# `property(...)` call as a hook that could receive an assigned docstring and
# `attrgetter` as a docstring read, so it screened the markup again. Neither
# can hand a docstring back, so this library also runs in the workspace
# sandbox.
GETTER_MODULE_CASE = "omp-native-shell-python-heredoc-imports-a-library-with-getter-properties"
GETTER_MODULE_PATH = "getterrecipes/__init__.py"
GETTER_MODULE = (
    '"""Small number helpers.\n\n'
    ".. note:: Every helper also takes complex numbers.\n"
    '"""\n\n'
    "from operator import (\n"
    "    attrgetter,\n"
    "    itemgetter,\n"
    ")\n\n"
    "real = attrgetter('real')\n"
    "first = itemgetter(0)\n\n\n"
    "def _make_getter(method, message):\n"
    "    method.__doc__ = message\n"
    "    return property(method)\n\n\n"
    "class Point:\n"
    '    """A point on the plane.\n\n'
    "    .. note:: Coordinates are kept as one complex number.\n"
    '    """\n\n'
    "    def __init__(self, z):\n"
    "        self._z = z\n\n"
    "    def _x(self):\n"
    "        return real(self._z)\n\n"
    "    x = _make_getter(_x, 'The x coordinate.')\n"
)
