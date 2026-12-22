"""Workspace libraries that a quick `python3 -` probe imports.

Each one used to send the probe to review although nothing in it reaches
past the workspace, so the sandboxed run must stay quiet.
"""

from __future__ import annotations

# A plugin loader that imports modules by a computed name and says in its
# docstring that "builtins" are supported. The screen for code run from a
# string matched the word in that prose.
COMPUTED_IMPORT_CASE = "omp-native-shell-python-heredoc-imports-a-library-that-loads-modules-by-name"
COMPUTED_IMPORT_PATH = "pluginloader/__init__.py"
COMPUTED_IMPORT_MODULE = (
    '"""Load plugins by name."""\n\n'
    "from importlib import import_module\n\n\n"
    "def load(modname):\n"
    '    """Import a plugin module by name.\n\n'
    "    Many builtins in the standard library are also supported.\n"
    '    """\n'
    "    return import_module(modname)\n"
)

# A large vendored utility library, the size of a popular iteration-recipe
# package. Each question the hook asks about the probe screened every module
# the probe imports again, so a library this size ran the evaluation past the
# hook's time budget, and the timeout sent a probe the sandbox would have run
# to review. One character past ASCII anywhere in a source, here in a
# docstring, slows every screen of it several times over, which is what
# carries a library this size past the budget.
LARGE_LIBRARY_CASE = "omp-native-shell-python-heredoc-imports-a-large-local-library"
LARGE_LIBRARY_PATH = "biglib/__init__.py"
_LARGE_LIBRARY_HEAD = (
    '"""Iteration helpers, in the style of the itertools recipes.\n\n'
    "A na\u00efve version would copy every input; these helpers stream it.\n"
    '"""\n\n'
    "from collections import deque\n"
    "from functools import partial, reduce, wraps\n"
    "from itertools import chain, count, cycle, groupby, islice, repeat, tee, zip_longest\n"
    "from operator import itemgetter, mul\n\n"
    "_marker = object()\n\n"
)
_LARGE_LIBRARY_RECIPE = (
    "def take_{n}(iterable, n={n}):\n"
    '    """Return the first *n* items of *iterable* as a list.\n\n'
    "        >>> take_{n}(range(10), 3)\n"
    "        [0, 1, 2]\n\n"
    "    .. note:: See the itertools recipes for more.\n"
    '    """\n'
    "    return list(islice(iterable, n))\n\n\n"
    "def window_{n}(seq, size={n}, fillvalue=None, step=1):\n"
    '    """Return a sliding window of width *size* over *seq*."""\n'
    "    it = iter(seq)\n"
    "    window = deque(islice(it, size), maxlen=size)\n"
    "    if len(window) < size:\n"
    "        yield tuple(chain(window, repeat(fillvalue, size - len(window))))\n"
    "        return\n"
    "    yield tuple(window)\n"
    "    for i, item in enumerate(it, 1):\n"
    "        window.append(item)\n"
    "        if i % step == 0:\n"
    "            yield tuple(window)\n\n\n"
    "class peekable_{n}:\n"
    '    """Wrap an iterator to allow a lookahead."""\n\n'
    "    def __init__(self, iterable):\n"
    "        self._it = iter(iterable)\n"
    "        self._cache = deque()\n\n"
    "    def __iter__(self):\n"
    "        return self\n\n"
    "    def peek(self, default=_marker):\n"
    "        if not self._cache:\n"
    "            try:\n"
    "                self._cache.append(next(self._it))\n"
    "            except StopIteration:\n"
    "                if default is _marker:\n"
    "                    raise\n"
    "                return default\n"
    "        return self._cache[0]\n\n"
    "    def __next__(self):\n"
    "        if self._cache:\n"
    "            return self._cache.popleft()\n"
    "        return next(self._it)\n\n\n"
    "def grouped_{n}(iterable, key=None):\n"
    '    """Group consecutive items and count each group."""\n'
    "    getter = itemgetter(0) if key is None else key\n"
    "    pairs = zip_longest(count(), iterable)\n"
    "    return [(k, sum(1 for _ in g)) for k, g in groupby(pairs, getter)]\n\n\n"
    "def product_{n}(values, start=1):\n"
    '    """Multiply *values* together."""\n'
    "    return reduce(mul, values, start)\n\n\n"
)
LARGE_LIBRARY_MODULE = _LARGE_LIBRARY_HEAD + "".join(_LARGE_LIBRARY_RECIPE.format(n=n) for n in range(90))

# A template-engine style utility module: it quotes URLs with
# `urllib.parse` and loads objects by dotted name with `__import__`. The
# dynamic lookup counted the parse-only import as a network client, so
# inline source calling one of its helpers waited for review instead of
# running in a sandbox that withholds the network anyway.
URL_HELPERS_CASE = "omp-native-shell-python-inline-imports-a-url-quoting-lib-that-loads-by-name"
URL_HELPERS_PATH = "urlkit/__init__.py"
URL_HELPERS_MODULE = (
    '"""Text and URL helpers."""\n\n'
    "from urllib.parse import quote_from_bytes\n\n\n"
    "def import_string(import_name):\n"
    '    """Import an object given its dotted name."""\n'
    "    module, obj = import_name.rsplit('.', 1)\n"
    "    return getattr(__import__(module, None, None, [obj]), obj)\n\n\n"
    "def urlize(text):\n"
    '    """Quote ``text`` for use in a URL path."""\n'
    "    return quote_from_bytes(text.encode('utf-8'), safe='@/')\n"
)

# A library of function signatures, the shape of a functional-programming
# toolkit: it names the `builtins` module and `eval`/`compile` as keys of a
# registry, compiles a regular expression, and documents a helper in
# reStructuredText that it reads back through `__doc__`. A heredoc probe that
# imports it takes the same read-only evaluation route as the `python -c`
# spelling, since none of that text reaches past the workspace.
SIGNATURES_CASE = "omp-native-shell-python-heredoc-imports-a-library-that-names-builtins"
SIGNATURES_PATH = "sigkit/__init__.py"
SIGNATURES_MODULE = (
    "import builtins\n"
    "import re\n\n"
    "NUMBER = re.compile(r'[0-9]+')\n"
    "REGISTRY = {builtins: dict(eval=[1], compile=[2])}\n\n\n"
    "def take(seq):\n"
    '    """Return the first item.\n\n'
    "    .. versionadded:: 1.1.0\n"
    '    """\n'
    "    return seq[0]\n\n\n"
    "DOC = take.__doc__\n"
)

# An iteration toolkit's id helper: it imports `socket` only to read the
# local host name for a unique-id prefix, and looks attributes up by name with
# `getattr`. Python fed on standard input that imports it was routed on the
# strict network screen, where a dynamic lookup keeps every client name, so
# the probe waited for review although the library names no network client.
HOSTNAME_IDS_CASE = "omp-native-shell-python-heredoc-imports-a-lib-that-reads-the-host-name"
HOSTNAME_IDS_PATH = "hostkit/__init__.py"
HOSTNAME_IDS_MODULE = (
    '"""Unique ids and attribute helpers."""\n\n'
    "import os\n\n\n"
    "class SeqIds:\n"
    '    """Hand out ids prefixed with the host name and process id."""\n\n'
    "    def __init__(self):\n"
    "        import socket\n"
    "        self.prefix = f'{socket.gethostname()}-{os.getpid()}'\n"
    "        self.count = 0\n\n"
    "    def next(self):\n"
    "        self.count += 1\n"
    "        return f'{self.prefix}-{self.count}'\n\n\n"
    "def first_attr(obj, *names):\n"
    '    """Return the first attribute of ``obj`` that is set."""\n'
    "    for name in names:\n"
    "        value = getattr(obj, name, None)\n"
    "        if value is not None:\n"
    "            return value\n"
    "    return None\n"
)

STAT_DOC_CASE = "omp-native-shell-python-heredoc-imports-a-lib-with-a-one-colon-doc-note"
STAT_DOC_PATH = "statkit/__init__.py"
STAT_DOC_MODULE = (
    '"""Small statistics helpers."""\n'
    "\n"
    "\n"
    "def _copy_doc(func):\n"
    "    return func.__doc__ or ''\n"
    "\n"
    "\n"
    "class Stats:\n"
    '    """Hold numeric values."""\n'
    "\n"
    "    def __init__(self, data):\n"
    "        self.data = sorted(data)\n"
    "\n"
    "    def trim_relative(self, amount=0.15):\n"
    '        """Cut a share of values off each end.\n'
    "\n"
    "        .. note:\n"
    "\n"
    "            This operation modifies the data in-place.\n"
    "\n"
    '        """\n'
    "        size_diff = int(len(self.data) * amount)\n"
    "        if size_diff:\n"
    "            self.data = self.data[size_diff:-size_diff]\n"
    "        return self\n"
    "\n"
    "    def mean(self):\n"
    '        """Return the mean."""\n'
    "        return sum(self.data) / len(self.data)\n"
    "\n"
    "\n"
    "TRIM_DOC = _copy_doc(Stats.trim_relative)\n"
)

# The same registry library, probed between a `git status` and a `git diff`.
# Its text names builtins, which held the fed program for review in a chain
# although `python3 -c` with the same import ran in the workspace sandbox.
BETWEEN_READERS_CASE = "omp-native-shell-python-heredoc-library-probe-between-git-reads"

# A small command-line tool of the project that adds up rows it reads from
# standard input. Rows piped into it already ran in the workspace sandbox;
# the same rows typed with a quoted heredoc waited for review.
TYPED_ROWS_CASE = "omp-native-shell-heredoc-rows-typed-into-a-project-script"
TYPED_ROWS_PATH = "tallykit/cli.py"
TYPED_ROWS_MODULE = (
    '"""Add up the count column for one name."""\n\n'
    "import csv\n"
    "import sys\n\n\n"
    "def total(rows, name):\n"
    "    return sum(int(count) for key, count in csv.reader(rows) if key == name)\n\n\n"
    'if __name__ == "__main__":\n'
    "    print(sys.argv[1], total(sys.stdin, sys.argv[1]))\n"
)

# A small template lexer whose operator and escape tables hold `~` and a lone
# backslash. The host-reach screen read those symbols as the home directory and
# a drive's root, so a check fed on standard input waited for review although
# `python3 -c` with the same program ran in the read-only sandbox.
LEXER_CASE = "omp-native-shell-python-heredoc-imports-a-lexer-library"
LEXER_PATH = "lexkit/__init__.py"
LEXER_MODULE = (
    '"""Split a template expression into tokens."""\n\n'
    "import re\n\n"
    "OPERATORS = {'+': 'add', '-': 'sub', '/': 'div', '~': 'concat'}\n"
    "ESCAPES = {'n': '\\n', 't': '\\t', 'b': '\\\\'}\n"
    "WORD = re.compile(r'\\s*([a-z]+|[-+/~])')\n"
    "ESCAPED = re.compile(r'\\\\[nt]')\n\n\n"
    "def tokens(text):\n"
    '    """Return the name of each token in ``text``.\n\n'
    "    A name such as '..' is read as text and never opened.\n"
    '    """\n'
    "    return [OPERATORS.get(word, 'name') for word in WORD.findall(text)]\n"
)

LIBRARY_PROBE_MODULES = {
    LEXER_CASE: (LEXER_PATH, LEXER_MODULE),
    TYPED_ROWS_CASE: (TYPED_ROWS_PATH, TYPED_ROWS_MODULE),
    COMPUTED_IMPORT_CASE: (COMPUTED_IMPORT_PATH, COMPUTED_IMPORT_MODULE),
    SIGNATURES_CASE: (SIGNATURES_PATH, SIGNATURES_MODULE),
    BETWEEN_READERS_CASE: (SIGNATURES_PATH, SIGNATURES_MODULE),
    LARGE_LIBRARY_CASE: (LARGE_LIBRARY_PATH, LARGE_LIBRARY_MODULE),
    URL_HELPERS_CASE: (URL_HELPERS_PATH, URL_HELPERS_MODULE),
    HOSTNAME_IDS_CASE: (HOSTNAME_IDS_PATH, HOSTNAME_IDS_MODULE),
    STAT_DOC_CASE: (STAT_DOC_PATH, STAT_DOC_MODULE),
}
