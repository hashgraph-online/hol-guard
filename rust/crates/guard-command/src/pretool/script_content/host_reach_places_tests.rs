use super::names_place;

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
        "'~ /etc/hosts'",
        "'..'",
        "'../notes'",
        "'pkg/.git/config'",
        r"'\\\\host/share'",
        "'kill -9 4242'",
        "f'~/{name}'",
    ] {
        assert!(names_place(code, false), "{code}");
    }
}

#[test]
fn a_docstring_is_skipped_unless_it_is_kept_or_names_a_place() {
    let code = "\"\"\"Tokens.\n\n.. [1] ../notes\n\"\"\"\nX = 1\n";
    assert!(!names_place(code, false));
    assert!(names_place(code, true));
    assert!(names_place(
        "\"\"\"See ../notes for more.\"\"\"\nX = 1\n",
        false
    ));
}
