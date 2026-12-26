use super::may_run;

/// A module loaded by a name no import statement shows is a file no check
/// opened.
#[test]
fn the_import_machinery_under_another_name_is_unread() {
    for program in [
        "import importlib\ngetattr(importlib, 'import_module')('probe')",
        "import importlib\nload = getattr(importlib, 'import_' + 'module')\nload('probe')",
        "import importlib as il\nil.import_module('probe')",
        "import sys, importlib as il\nvars(il)",
        "from importlib import import_module as load\nload('probe')",
        "from importlib import (\n    import_module as load,\n)\nload('probe')",
        "from importlib import import_module\nload = import_module\nload('probe')",
        "from importlib import import_module\nlist(map(import_module, ['probe']))",
        "from importlib import *\nimport_module(name)",
        "import importlib\nload = importlib.import_module\nload('probe')",
        "import importlib\nimportlib.import_module(name)",
        "import importlib\nimportlib.import_module('.probe', 'pkg')",
        "load = __import__\nload('probe')",
        "__import__(name)",
        "list(map(__import__, ['probe']))",
        "import sys\ngetattr(sys.modules['importlib'], name)('probe')",
        "import importlib\ntools = [importlib]\ntools[0].import_module('probe')",
        "from importlib._bootstrap import _gcd_import as load\nload('probe')",
        "import importlib.resources\nimportlib.resources.files('probe')",
        "from importlib.resources import files\nfiles('probe')",
        "from importlib import resources\nresources.files('probe')",
        "if True: import importlib as il",
    ] {
        assert!(may_run(program), "{program}");
    }
}

#[test]
fn a_function_that_imports_the_module_a_string_names_is_unread() {
    for program in [
        "from importlib.metadata import entry_points\nfor e in entry_points():\n    e.load()",
        "import logging.config\nlogging.config.dictConfig({'version': 1})",
        "from unittest import mock\nmock.patch('probe.name').start()",
        "from unittest.mock import patch\nwith patch.dict('probe.TABLE', {}):\n    pass",
        "import types\ntypes.FunctionType(code, {})()",
        "import os\ngetattr(os, 'sys' + 'tem')('python3 probe.py')",
        "\u{ff45}xec(open('probe.py').read())",
        "\u{1d41e}xec(open('probe.py').read())",
    ] {
        assert!(may_run(program), "{program}");
    }
}

/// An import the scan of the modules reads, and words that only look alike.
#[test]
fn a_readable_import_is_read() {
    for program in [
        "import pkg\nprint(pkg.X)",
        "import importlib\nm = importlib.import_module('pkg.part')\nprint(m.X)",
        "import importlib, sys\nprint(importlib.util.find_spec('pkg'))",
        "import sys, importlib  # both\nimport pkg\nimportlib.reload(pkg)",
        "import importlib.util, importlib.metadata\nprint(importlib.metadata.version('pkg'))",
        "from importlib import metadata, util\nprint(metadata.version('pkg'))",
        "from importlib import import_module\nprint(import_module('pkg').X)",
        "from importlib.metadata import version\nprint(version('pkg'))",
        "print(__import__('pkg').X)",
        "from unittest.mock import Mock, patch\nimport pkg\nwith patch.object(pkg, 'X', 2):\n    print(pkg.X)",
        "import pkg\nfor name in dir(pkg):\n    print(name, getattr(pkg, name))",
        "print('dispatch(\"a\")', 'caf\u{e9}', '\u{2713}', '\u{2122}', '20 \u{b0}C')",
    ] {
        assert!(!may_run(program), "{program}");
    }
}
