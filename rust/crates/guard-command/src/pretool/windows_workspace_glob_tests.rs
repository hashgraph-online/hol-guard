use super::{chain, chain_named, fixture, run, touch, Program};

/// `rg -ln KEY src handlers_*.ts` with no handler module: the shell hands the
/// pattern over unchanged, so the reader takes it as the missing name it is.
#[test]
fn an_unquoted_pattern_that_matches_nothing_reaches_the_reader_as_written() {
    let f = fixture();
    touch(&f.app.join("src/a.ts"));
    for command in [
        r#"rg -ln "export" src handlers_*.ts | head"#,
        r#"cd src && rg -n "export" . | head -5; rg -ln "export" . handlers_*.ts | head"#,
        "rg -n export src/handler?.ts",
    ] {
        let chain = chain_named(&f, command);
        let reader = run(chain.steps.last().unwrap());
        let Program::Reader { stages } = &reader.program else {
            panic!("{command}: {reader:?}");
        };
        assert!(
            stages[0].iter().any(|word| word.contains(['*', '?'])),
            "{command}: {stages:?}"
        );
    }
}

/// A pattern the shell could expand, or that reaches anything but a reader,
/// keeps its review.
#[test]
fn a_pattern_the_shell_could_expand_or_a_program_could_read_keeps_its_review() {
    let f = fixture();
    touch(&f.app.join("src/a.ts"));
    touch(&f.app.join("src/handlers_b.ts"));
    touch(&f.app.join("handlers_a.ts"));
    let commands = [
        // A name the pattern matches, in the directory the step runs in.
        r#"rg -ln "export" src handlers_*.ts | head"#,
        r#"cd src && rg -ln "export" . handlers_*.ts | head"#,
        // A pattern below a pattern, a bracket, or a credential name.
        "rg -n export src/*/a.ts",
        "rg -n export . routes_[ab].ts",
        "rg -n export . api_token_*.txt",
        // An earlier step that could write a match, and a pattern handed to
        // a program rather than the reader.
        "node node_modules/jest/bin/jest.js; rg -ln export . routes_*.ts",
        "node node_modules/jest/bin/jest.js routes_*.ts",
    ];
    for command in commands {
        assert!(chain(&f, command).is_none(), "{command}");
    }
}

/// A Python heredoc before the search may write a name the pattern would
/// match before the list runs, so a pattern in the list after it keeps its
/// review while an exact list after it is still read.
#[test]
fn a_pattern_after_a_python_heredoc_keeps_its_review() {
    let f = fixture();
    touch(&f.app.join("src/a.ts"));
    let read = |tail: &str| {
        let command = format!("python3 - <<'PY'\nprint(1)\nPY\n{tail}");
        super::super::split_with_hosts(&command, &f.app, f.home.to_str())
    };
    assert!(read("rg -ln export . handlers.ts").is_some());
    assert!(read("rg -ln export . handlers_*.ts").is_none());
}
