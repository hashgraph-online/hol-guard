"""A local library whose docstrings carry reStructuredText markup."""

from __future__ import annotations

# Many libraries document themselves in reStructuredText and read their own
# docstrings back (`func.__doc__ = ...`). Markup such as `.. note::` and
# `.. [1] https://...` then sits in a string Guard screens, where `..` looks
# like a path out of the workspace. A heredoc that only imports the library
# runs in the read-only evaluation sandbox, as its `python -c` spelling does.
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
