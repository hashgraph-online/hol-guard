//! The literal scan splits each `STRING` match into prefix, body and span
//! from the matched text instead of resolving capture groups, which runs the
//! regex crate's slower capturing engine over every long docstring.

/// The prefix, body and span the capture groups give each match.
fn by_captures(code: &str) -> Vec<(usize, String, String, usize)> {
    super::STRING
        .captures_iter(code)
        .map(|captures| {
            let word = captures.get(1).unwrap();
            let body = captures.iter().skip(2).flatten().next().unwrap();
            let whole = captures.get(0).unwrap();
            (
                word.start(),
                word.as_str().to_owned(),
                body.as_str().to_owned(),
                whole.end(),
            )
        })
        .collect()
}

fn by_split(code: &str) -> Vec<(usize, String, String, usize)> {
    super::matched(code)
        .map(|literal| {
            (
                literal.start,
                literal.word.to_owned(),
                literal.body.to_owned(),
                literal.end,
            )
        })
        .collect()
}

#[test]
fn the_split_reads_what_the_capture_groups_read() {
    let samples = [
        "\"\"\"Module \u{2014} docs\\n.\"\"\"\nx = 1\n",
        "x = rb'\\x00' + f\"{y}/z\" + u'caf\u{e9}' + caf\u{e9}'s'\n",
        "s = '''multi\nline''' if a else \"esc\\\"aped\"\n",
        "e = \"\" + '' + \"\"\"\"\"\" + ''''''\n",
        "u = \"\"\"never closed \"inner\" text\n",
        "q = '''a''' '''b''' \"\"\"c\"\"\"\"d\"\n",
        "t = 'it\\'s' \"tab\\t\" 'unterminated\nnext = \"line\"\n",
        "n = \"\"\"\"quoted start\"\"\" + '''\\'''' \n",
        "z = ''' + \"\"\" + '''\n",
        "\"\"\"\"\"\"\"",
        "plain text with no quotes at all",
    ];
    for code in samples {
        assert_eq!(by_split(code), by_captures(code), "{code:?}");
    }
    assert_eq!(
        super::literal_spans(samples[1]),
        by_captures(samples[1])
            .iter()
            .map(|(start, _, _, end)| (*start, *end))
            .collect::<Vec<_>>()
    );
}

#[test]
fn a_large_docstring_module_is_scanned_quickly() {
    let paragraph =
        "Split the iterable \u{2014} lazily \u{2192} see `chunked` for na\u{ef}ve use.\n";
    let mut code = String::new();
    for index in 0..400 {
        code.push_str(&format!(
            "def f{index}(x):\n    \"\"\"{}    >>> f{index}('a\\\\b')\n    \"\"\"\n    return x\n\n",
            paragraph.repeat(6)
        ));
    }
    assert!(code.len() > 150_000);
    assert_eq!(by_split(&code), by_captures(&code));
    let started = std::time::Instant::now();
    for _ in 0..10 {
        assert_eq!(super::literal_spans(&code).len(), 400);
        let mut unused = false;
        assert_eq!(super::literals(&code, &mut unused).len(), 400);
    }
    // Counting every branch for a coverage report slows the scan several times.
    let counted = std::env::var_os("LLVM_PROFILE_FILE").is_some();
    assert!(
        started.elapsed() < std::time::Duration::from_secs(if counted { 5 } else { 1 }),
        "{:?}",
        started.elapsed()
    );
}
