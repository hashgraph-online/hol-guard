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

LIBRARY_PROBE_MODULES = {
    COMPUTED_IMPORT_CASE: (COMPUTED_IMPORT_PATH, COMPUTED_IMPORT_MODULE),
}
