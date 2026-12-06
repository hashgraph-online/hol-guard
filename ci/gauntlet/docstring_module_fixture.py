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
