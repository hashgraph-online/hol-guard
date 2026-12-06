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
