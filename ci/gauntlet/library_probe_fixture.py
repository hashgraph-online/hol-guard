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

# An escape table for a small config format whose key is two backslashes,
# the escaped form of one. The path screen read it as the start of a Windows
# network path.
ESCAPE_TABLE_CASE = "omp-native-shell-python-heredoc-imports-a-library-with-a-backslash-escape-table"
ESCAPE_TABLE_PATH = "escapetable/__init__.py"
ESCAPE_TABLE_MODULE = (
    '"""Escape sequences of a small config format."""\n\n'
    "ESCAPES = {\n"
    '    "\\\\b": "\\u0008",\n'
    '    "\\\\t": "\\u0009",\n'
    '    "\\\\\\\\": "\\u005C",  # backslash\n'
    "}\n"
)

LIBRARY_PROBE_MODULES = {
    COMPUTED_IMPORT_CASE: (COMPUTED_IMPORT_PATH, COMPUTED_IMPORT_MODULE),
    ESCAPE_TABLE_CASE: (ESCAPE_TABLE_PATH, ESCAPE_TABLE_MODULE),
}
