use super::{Constructs, Keyed};

fn words(text: &str) -> Vec<String> {
    text.split_whitespace().map(str::to_owned).collect()
}

/// Feeds `items` in order and returns each item's skip, `None` for a close,
/// or stops at the first refusal.
fn read(items: &[(&str, bool, bool)]) -> Option<(Vec<Option<usize>>, bool)> {
    let mut constructs = Constructs::default();
    let mut skips = Vec::new();
    for &(text, piped, assigns) in items {
        match constructs.item(&words(text), piped, assigns)? {
            Keyed::Command { skip } => skips.push(Some(skip)),
            Keyed::Close | Keyed::Header { .. } => skips.push(None),
        }
    }
    Some((skips, constructs.closed()))
}

#[test]
fn keywords_are_skipped_and_closers_close() {
    let (skips, closed) = read(&[
        ("until grep -q ok out.log", false, false),
        ("do sleep 5", false, false),
        ("done", false, false),
        ("tail -5 out.log", false, false),
    ])
    .unwrap();
    assert_eq!(skips, vec![Some(1), Some(1), None, Some(0)]);
    assert!(closed);

    let (skips, closed) = read(&[
        ("if ! grep -q ok out.log", false, false),
        ("then echo waiting", false, false),
        ("elif true", false, false),
        ("else tail out.log", false, false),
        ("fi", false, false),
    ])
    .unwrap();
    assert_eq!(skips, vec![Some(2), Some(1), Some(1), Some(1), None]);
    assert!(closed);

    let (skips, closed) = read(&[
        ("while true", false, false),
        ("do if grep -q ok out.log", false, false),
        ("then break", false, false),
        ("fi", false, false),
        ("done", false, false),
    ])
    .unwrap();
    assert_eq!(skips, vec![Some(1), Some(2), Some(1), None, None]);
    assert!(closed);
}

#[test]
fn an_assignment_outside_any_construct_is_still_read() {
    let (skips, closed) =
        read(&[("f=out.log", false, true), ("tail \"$f\"", false, false)]).unwrap();
    assert_eq!(skips, vec![Some(0), Some(0)]);
    assert!(closed);
}

#[test]
fn a_plain_for_header_opens_a_loop_and_names_its_variable() {
    let mut constructs = Constructs::default();
    match constructs.item(&words("for f in index about.v2 a/b"), false, false) {
        Some(Keyed::Header { name }) => assert_eq!(name, "f"),
        _ => panic!("a plain header"),
    }
    assert!(!constructs.closed());
    let (skips, closed) = read(&[
        ("for f in a b", false, false),
        ("do cat out.log", false, false),
        ("done", false, false),
    ])
    .unwrap();
    assert_eq!(skips, vec![None, Some(1), None]);
    assert!(closed);
}

#[test]
fn an_unclosed_construct_is_reported_open() {
    let (_, closed) = read(&[
        ("until grep -q ok out.log", false, false),
        ("do sleep 5", false, false),
    ])
    .unwrap();
    assert!(!closed);
}

#[test]
fn refused_shapes() {
    for items in [
        // An assignment inside a loop or a branch, whole or as a prefix.
        vec![
            ("while true", false, false),
            ("do f=other.log", false, true),
        ],
        vec![
            ("if true", false, false),
            ("then LC_ALL=C tail out.log", false, true),
        ],
        vec![("until f=x true", false, true)],
        // A closer with nothing open, piped, or a continuer with nothing open.
        vec![("done", false, false)],
        vec![("fi", false, false)],
        vec![("do sleep 5", false, false)],
        vec![("then echo hi", false, false)],
        vec![
            ("while true", false, false),
            ("do sleep 1", false, false),
            ("done", true, false),
        ],
        // A keyword with no command after it.
        vec![("while", false, false)],
        vec![("until !", false, false)],
        vec![("if true", false, false), ("then", false, false)],
        // A `for` outside the plain header shape, or after another keyword.
        vec![("for f", false, false)],
        vec![("for f in", false, false)],
        vec![("for f of a", false, false)],
        vec![("for IFS in a", false, false)],
        vec![("for PWD in a", false, false)],
        // The unroller's name rule: no uppercase name, no name zsh ties to a search path, no
        // proxy variable.
        vec![("for PATH in a", false, false)],
        vec![("for path in a", false, false)],
        vec![("for http_proxy in a", false, false)],
        vec![("for 1x in a", false, false)],
        vec![("for f in $x[1]", false, false)],
        vec![("for f in ${x:-a}", false, false)],
        vec![("for f in $(ls)", false, false)],
        vec![("for f in \"*.html\"", false, false)],
        vec![("for f in 'a b'", false, false)],
        vec![("for f in a", true, false)],
        vec![("for f in a=b", false, true)],
        vec![
            ("while true", false, false),
            ("do for f in a", false, false),
        ],
    ] {
        assert!(read(&items).is_none(), "{items:?}");
    }
}

/// A line break ends a step like `;`, and a plain `for` header binds only
/// its own name.
#[test]
fn line_breaks_and_plain_for_headers_keep_the_literal() {
    let substituted = super::super::substitute;
    for (command, expected) in [
        ("F=a\nrm $F", "F=a\nrm a"),
        ("F=a; F=b \nrm $F", "F=a; F=b \nrm b"),
        ("F=a; F=b\t\n\nrm $F", "F=a; F=b\t\n\nrm b"),
        (
            "F=a && for x in 1; do rm $F; done",
            "F=a && for x in 1; do rm a; done",
        ),
        (
            "P=site\nfor f in index about; do \n  cat $P/$f.html\ndone\n",
            "P=site\nfor f in index about; do \n  cat site/$f.html\ndone\n",
        ),
        // Construct keywords after the seal are read past, not taken for the command.
        (
            "P=site; for f in index about; do cat $P/$f.html; if true; then echo ok; fi; done",
            "P=site; for f in index about; do cat site/$f.html; if true; then echo ok; fi; done",
        ),
    ] {
        assert_eq!(
            substituted(command).as_deref(),
            Some(expected),
            "{command:?}"
        );
    }
    for command in [
        "F=a \\\nrm $F",
        // Inside double quotes a backslash and a line break vanish too, and
        // a quoted break would split the word the scans read.
        "PQ=a\n\"ev\\\nal\" \"P\\\nQ=b\"\ncat $PQ",
        "F=a\necho \"x\ny\"\nrm $F",
        "F=a\necho 'x\ny'\nrm $F",
        "F=a; for F in b; do rm $F; done",
        // The loop walks a value this pass never read.
        "F=a; for x in $G; do rm $F; done",
        "for x in $F; do F=a; rm $F; done",
        "F=a; for x in 1 | cat; do rm $F; done",
        // A nested header rebinds its name on each outer pass.
        "F=a; for x in 1 2; do cat $F; for F in b; do true; done; done",
        "F=a; for x in 1 2; do cat $F; for y in b; do true; done; done",
        // Text the pass cannot see, inside a loop body, may rebind a name an earlier word of the
        // body was given before the next pass reads it.
        "F=a; for x in 1 2; do cat $F; echo *; eval \"$CODE\"; done",
        "F=a; for x in 1 2; do cat $F; echo *; F=b; done",
        "F=a; for x in 1 2; do cat $F; if true; then eval \"$CODE\"; fi; done",
    ] {
        assert_eq!(substituted(command), None, "{command:?}");
    }
}

/// A loop over plain words gives its variable one of those words, so a body
/// that prints it first still has the folder written in. A header may walk a
/// file pattern or a name the chain bound.
#[test]
fn a_plain_loop_variable_does_not_hide_the_rest_of_the_body() {
    let substituted = super::super::substitute;
    for (command, expected) in [
        (
            "M=src; for f in one two; do echo \"$f\"; cat $M/$f.ts; done",
            "M=src; for f in one two; do echo \"$f\"; cat src/$f.ts; done",
        ),
        (
            "M=src; for f in one two; do echo \"== $f ==\"; cat \"$M/$f.ts\" | head -5; done; ls $M",
            "M=src; for f in one two; do echo \"== $f ==\"; cat \"src/$f.ts\" | head -5; done; ls src",
        ),
        (
            "M=src; for f in $M/one.ts ${M}/two.ts; do wc -l $f; done",
            "M=src; for f in src/one.ts src/two.ts; do wc -l $f; done",
        ),
        (
            "M=src; for f in $M/*.ts; do wc -l $f; done",
            "M=src; for f in src/*.ts; do wc -l $f; done",
        ),
    ] {
        assert_eq!(
            substituted(command).as_deref(),
            Some(expected),
            "{command:?}"
        );
    }
    for command in [
        // A quote in the middle of a header word is outside the plain shape.
        "M=src; for f in \"$M\"/one.ts; do wc -l $f; done",
        // One pass spells the name of a bound variable, or a builtin that sets it.
        "M=src; for f in a M; do printf -v $f x; cat $M/one.ts; done",
        "M=src; for f in a read; do $f M; cat $M/one.ts; done",
        "M=src; for f in a IFS; do read $f; cat $M/one.ts; done",
    ] {
        assert_eq!(substituted(command), None, "{command:?}");
    }
    // The matches of a pattern are not spelled, so a printed name still seals.
    assert_eq!(
        substituted("M=src; for f in *.md; do echo \"$f\"; cat $M/one.ts; done"),
        None
    );
}

/// A folder named from the root or the home directory keeps the loop read
/// while every step only prints.
#[test]
fn a_rooted_loop_setting_holds_only_for_readers() {
    for command in [
        "M=/srv/app/src; for f in one two; do echo \"$f\"; cat $M/$f.ts; done",
        "M=~/app/src; for f in one two; do head -9 $M/$f.ts 2>/dev/null | head -3; done",
        "M=$HOME/app/src; for f in $M/*.ts; do wc -l $f; done",
    ] {
        assert!(super::settings_hold(command), "{command:?}");
    }
    for command in [
        "M=/srv/app/src; for f in one; do sed -n 1p $M/$f.ts; done",
        "M=/srv/app/src; for f in one; do cat $M/$f.ts > out.txt; done",
        "M=/srv/app/src; for f in one; do cat $M/$f.ts | tee out.txt; done",
        "M=/srv/app/src; for f in one; do cat $M/$f.ts; done; rm notes.md",
        "M=/srv/app/src; mkdir -p $M; for f in one; do cat $M/$f.ts; done",
        "M=/srv/app/src; for f in one; do bash $M/$f.sh; done",
        "M=/srv/app/src; for f in one; do cat $M/$f.ts >$f; done",
    ] {
        assert!(!super::settings_hold(command), "{command:?}");
    }
}

/// A setting before a `for` loop may start at the working or home directory,
/// which the shell sets and Guard projects; any other expansion holds.
#[test]
fn a_loop_setting_may_start_only_at_the_working_directory() {
    for command in [
        "H=$PWD/copies; for f in notes; do cp $f.md $H/; done",
        "H=copies; for f in notes; do cp $f.md $H/; done",
        "H=\"${PWD}/copies\"; for f in notes; do cp $f.md $H/; done",
        // An option spelled with `=` assigns nothing.
        "P=site; for f in index about; do chromium --headless --virtual-time-budget=1000 --dump-dom file://$P/$f.html; done",
    ] {
        assert!(super::settings_hold(command), "{command:?}");
    }
    // A setting from the home directory or the root keeps the loop unread: the copy it names
    // may land outside the workspace, which the unsubstituted text reviews.
    for command in [
        "H=${HOME}/other-project/copies; mkdir -p $H && for f in notes; do cp $f.md $H/; done",
        "H=$HOME/copies; for f in notes; do cp $f.md $H/; done",
        "H=$PWDX/copies; for f in notes; do cp $f.md $H/; done",
        "H=/home/user/other-project/copies; for f in notes; do cp $f.md $H/; done",
        "H=\"/srv/copies\"; for f in notes; do cp $f.md $H/; done",
        "H='/srv/copies'; for f in notes; do cp $f.md $H/; done",
        "H=~/copies; for f in notes; do cp $f.md $H/; done",
        "H=$HOMEDIR/copies; for f in notes; do cp $f.md $H/; done",
        "H=${PWD}/$(id -u); for f in notes; do cp $f.md $H/; done",
        "H=$OTHER/copies; for f in notes; do cp $f.md $H/; done",
    ] {
        assert!(!super::settings_hold(command), "{command:?}");
    }
}

#[test]
fn a_closer_that_only_discards_or_merges_output_still_closes() {
    for quiet in ["2>/dev/null", ">/dev/null", "2>&1"] {
        let mut constructs = Constructs::default();
        assert!(matches!(
            constructs.item(&words("for f in a b"), false, false),
            Some(Keyed::Header { .. })
        ));
        assert!(matches!(
            constructs.item(&words("echo x"), false, false),
            Some(Keyed::Command { skip: 0 })
        ));
        assert!(matches!(
            constructs.item(&words(&format!("done {quiet}")), false, false),
            Some(Keyed::Close)
        ));
        assert!(constructs.closed(), "{quiet}");
    }
    for tail in ["2>out.log", "> /dev/null", "2>/dev/null 2>&1", ">>notes.md"] {
        let mut constructs = Constructs::default();
        constructs.item(&words("for f in a b"), false, false);
        constructs.item(&words("echo x"), false, false);
        let _ = constructs.item(&words(&format!("done {tail}")), false, false);
        assert!(!constructs.closed(), "{tail}");
    }
}

#[test]
fn rooted_output_proof_accepts_only_complete_literal_quotes_or_known_sinks() {
    for word in [r#""a>b""#, "'a>b'", ">/dev/null", "2>&1"] {
        assert!(super::writes_nothing(word), "{word}");
    }
    for word in [r#""a">"b""#, r#""a>b"suffix"#] {
        assert!(!super::writes_nothing(word), "{word}");
    }
}
