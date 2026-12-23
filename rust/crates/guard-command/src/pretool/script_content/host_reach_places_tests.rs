use super::{docstrings_named, names_place};

#[test]
fn a_symbol_names_a_place_only_for_a_call_that_opens_or_expands_it() {
    for code in [
        "OPERATORS = {'~': 'tilde', '/': 'div'}",
        r"ESCAPES = {'\\': 'backslash'}",
        r"PARTS = text.split('\\')",
        r"SEPARATORS = ('/', '\\')",
        "base = root + '/' + 'sub'",
        "",
    ] {
        assert!(!names_place(code, false), "{code}");
    }
    for code in [
        "open('~')",
        "os.path.expanduser('~')",
        "os.path.expanduser( '~')",
        "os.listdir('/')",
        r"os.listdir('\\')",
        "'~/notes'",
        "'~' '/notes'",
        "'~other'",
        "HOSTS = '~ /etc/hosts'",
        "'..'",
        "'../notes'",
        "'pkg/.git/config'",
        r"'\\\\host/share'",
        "STOP = 'kill -9 4242'",
        "f'~/{name}'",
    ] {
        assert!(names_place(code, false), "{code}");
    }
}

#[test]
fn a_docstring_counts_only_when_it_is_kept() {
    for code in [
        "\"\"\"Tokens.\n\n.. [1] ../notes\n\"\"\"\nX = 1\n",
        "\"\"\"See ../notes for more.\"\"\"\nX = 1\n",
        "def split(name):\n    \"\"\"Refuse '..' in a name.\"\"\"\n    return name\n",
    ] {
        assert!(!names_place(code, false), "{code}");
        assert!(names_place(code, true), "{code}");
    }
    // Any other string of the module keeps counting.
    let code = "\"\"\"See ../notes.\"\"\"\nNOTES = '../notes'\n";
    assert!(names_place(code, false));
}

#[test]
fn only_a_source_that_names_a_docstring_reader_keeps_them() {
    for source in [
        "print(split.__doc__)",
        "import inspect\nprint(inspect.getdoc(split))",
        "help(split)",
        "import doctest\ndoctest.testmod()",
    ] {
        assert!(docstrings_named(&["X = 1", source]), "{source}");
    }
    for source in [
        "self.__dict__.update(old)",
        "value = getattr(node, name)",
        "def f():\n    \"\"\"Set __doc__ by hand.\"\"\"\n    return 1\n",
    ] {
        assert!(!docstrings_named(&[source]), "{source}");
    }
}

#[test]
fn a_pattern_that_starts_with_a_backslash_is_no_network_path() {
    for code in [
        r"ESCAPED = r'\\.'",
        r"ESCAPED = r'\\[abfnrtv]'",
        r"ESCAPED = re.compile(r'\\([!#$%&*])')",
        r"NEWLINE = '\\\\n'",
        r"JOINED = r'\\' + 'n'",
        "if '..' in name: raise ValueError(name)",
        "if part == '..': raise ValueError(name)",
        "POINTER = text.replace('~1', '/').replace('~0', '~')",
        "suffix = f\".{name.lstrip('.').lower()}\"",
    ] {
        assert!(!names_place(code, false), "{code}");
    }
    for code in [
        r"SHARE = r'\\host\share'",
        r"SHARE = r'\\host' + r'\share'",
        r"SHARE = 'at \\\\host/share'",
        r"DEVICE = r'\\.\pipe\x'",
        r"MIXED = r'\\/etc/passwd'",
        "UP = '..'",
        "os.path.join(root, '..')",
        "for up in ['..', name]: print(up)",
        "suffix = f\".{name or '.'}\"",
        "suffix = f\".{pick('.')}\"",
        "suffix = f\".{str.lstrip('.')}\"",
        "suffix = f\".{type(name).lstrip('.')}\"",
        "suffix = f\".{name.__class__.lstrip('.')}\"",
        "HOSTS = f\"{str.strip('/')}etc/hosts\"",
    ] {
        assert!(names_place(code, false), "{code}");
    }
}
