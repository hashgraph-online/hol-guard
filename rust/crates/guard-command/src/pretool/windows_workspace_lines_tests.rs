use super::joined;

#[test]
fn lines_are_the_list_a_semicolon_writes() {
    for (command, list) in [
        ("cd src\ncat a.py", "cd src ; cat a.py"),
        ("cd src;\n\n  cat a.py\n", "cd src ; cat a.py"),
        ("cat a |\nhead -3\nls", "cat a | head -3 ; ls"),
        ("cat a &&\nls || \necho no", "cat a && ls || echo no"),
        (
            "python3 -c '\nprint(1)\n'\necho done",
            "python3 -c '\nprint(1)\n' ; echo done",
        ),
        ("echo \"a\nb\"\nls *.md", "echo \"a\nb\" ; ls *.md"),
        ("(cd src && ls)\nls", "(cd src && ls) ; ls"),
    ] {
        assert_eq!(joined(command).as_deref(), Some(list), "{command}");
    }
}

#[test]
fn a_line_that_does_not_stand_alone_is_not_joined() {
    for command in [
        "ls",
        "ls\n",
        "ls \\\n-a",
        "ls\\\n",
        "echo \"a \\\nb\"\nls",
        "ls\r\ncat a",
        "echo one\\;\necho two",
        "echo one;;\necho two",
        "echo one &\necho two",
        "echo one\n&& echo two",
        "echo one\n; echo two",
        "echo one\n| cat",
        "echo one >\nout.txt",
        "echo one &&",
        "cat a |;\nhead -3",
        "cat a | ;\nhead -3",
        "cat a &&;\nls",
        "cat a || ;\nls",
        "cat a\nls |;\nhead -3",
        "echo one\necho two &&",
        "# note\nls",
        "ls # note\ncat a",
        "echo $HOME\nls",
        "echo `id`\nls",
        "echo $(\nid\n)",
        "echo 'one\necho two",
        "cat <<'EOF'\nx\nEOF\nls",
        "echo one\u{a0}\u{b}\nls\0",
    ] {
        assert_eq!(joined(command), None, "{command:?}");
    }
}
