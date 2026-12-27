use super::*;

fn restated(text: &str) -> Option<(String, bool)> {
    bare_targets(text).map(|restated| {
        let exact = restated.exact();
        (restated.text, exact)
    })
}

#[test]
fn a_name_that_needs_no_quotes_is_written_bare() {
    for (text, expected) in [
        (r#"make check > "notes.txt""#, "make check > notes.txt"),
        (
            "make check >> 'docs/notes.md' 2>&1",
            "make check >> docs/notes.md 2>&1",
        ),
        (r#"make check 2> "logs"/a.log"#, "make check 2> logs/a.log"),
        (
            r#"python3 a.py < "in.csv" | wc -l"#,
            "python3 a.py < in.csv | wc -l",
        ),
        (r#"(ls; date) &> "out.log""#, "(ls; date) &> out.log"),
        (
            "cat > \"docs/a.md\" <<'EOF'\nit's \"é\" > \"x y\"\nEOF\nls",
            "cat > docs/a.md <<'EOF'\nit's \"é\" > \"x y\"\nEOF\nls",
        ),
        (
            r#"for f in a b; do wc -l "$f" >> "counts.txt"; done"#,
            r#"for f in a b; do wc -l "$f" >> counts.txt; done"#,
        ),
    ] {
        assert_eq!(restated(text), Some((expected.to_owned(), true)), "{text}");
    }
}

#[test]
fn a_name_with_a_blank_stands_under_another_name_everywhere() {
    for (text, expected) in [
        (
            r#"make check > "my notes.txt""#,
            "make check > my_notes.txt",
        ),
        (r"make check > my\ notes.txt", "make check > my_notes.txt"),
        (
            r#"wc -l < "docs/my notes.txt""#,
            "wc -l < docs/my_notes.txt",
        ),
        (
            r#"make check > "run (1).log" 2>&1; tail -5 'run (1).log'"#,
            "make check > run__1_.log 2>&1; tail -5 run__1_.log",
        ),
        (
            "cat > 'my notes.md' <<'EOF'\nhello\nEOF\nwc -l 'my notes.md'",
            "cat > my_notes.md <<'EOF'\nhello\nEOF\nwc -l my_notes.md",
        ),
    ] {
        assert_eq!(restated(text), Some((expected.to_owned(), false)), "{text}");
    }
}

#[test]
fn a_target_that_is_not_plain_text_stays_as_written() {
    for text in [
        "make check > notes.txt",
        r#"make check > "$OUT/a.txt""#,
        r#"make check > "$(date).txt""#,
        "make check > \"`date`.txt\"",
        r#"make check > ~/"a b.txt""#,
        r#"make check > *"a b.txt""#,
        "make check > \"a\nb.txt\"",
        r#"make check > "~/a.txt""#,
        r#"make check >& "a b.txt""#,
        r#"make check >& "-""#,
        r#"make check > "-a""#,
        r#"make check > """#,
        // Rules know folders whose names hold a blank, and Guard's own files.
        r#"make check > "/srv/My Folder/a b.txt""#,
        r#"make check > "HOL Guard State""#,
        r#"make check > ".a b""#,
        // A comparison, not a redirect.
        r#"[[ "$t" > "20200101" ]] && echo ok"#,
        r#"[ "$t" \> "20200101" ] && echo ok"#,
        // Two names that would meet, and a stand-in already in use.
        r#"make a > "x y"; make b > "x&y""#,
        r#"cat x_y; make a > "x y""#,
        r#"cat ./"x_y"; make a > "sub/x y""#,
        r#"cat x\_y; make a > "x y""#,
        "cat > \"a b\" <<'EOF'\nnever closed",
        // The backslash takes in the line that would close the text.
        "cat > \"a b\" <<EOF\nx\\\nEOF\nls\nEOF",
    ] {
        assert_eq!(restated(text), None, "{text}");
    }
}

#[test]
fn a_program_that_could_run_the_file_keeps_the_refusal() {
    for text in [
        r#"bash < "my steps.sh""#,
        r#"python3 - < "my steps.py""#,
        r#"< "my steps.sh" bash"#,
        r#"(bash; cat) < "my steps.sh""#,
        r#"while read -r l; do $l; done < "my steps.txt""#,
        r#"cat a > "my steps.sh"; bash "my steps.sh""#,
        r#"cat a > "my steps.sh"; bash ./my\ steps.sh"#,
        r#"cat a > "sub/my steps.sh"; cd sub && . 'my steps.sh'"#,
        r#"cat a > "my steps.sh"; chmod +x "$PWD/my steps.sh""#,
        r#"cat a > "it's steps.sh"; bash "it's steps.sh""#,
        r#"cat a > "it's steps.sh"; bash it\'s\ steps.sh"#,
        "cat a > 'my steps.sh'; python3 - <<'E'\nrun('my steps.sh')\nE",
    ] {
        assert_eq!(restated(text), None, "{text}");
    }
}

/// The stand-in says nothing about where a link leads.
#[cfg(unix)]
#[test]
fn a_renamed_file_that_is_a_link_is_not_judged_by_its_stand_in() {
    let project = tempfile::tempdir().unwrap();
    let sub = project.path().join("sub");
    std::fs::create_dir(&sub).unwrap();
    std::fs::write(project.path().join("plain notes.txt"), "a").unwrap();
    std::os::unix::fs::symlink("/srv/elsewhere", project.path().join("my notes.txt")).unwrap();
    std::os::unix::fs::symlink("/srv/elsewhere", sub.join("sub notes.txt")).unwrap();
    let twice = project.path().join("again/again");
    std::fs::create_dir_all(&twice).unwrap();
    std::os::unix::fs::symlink("/srv/elsewhere", twice.join("deep notes.txt")).unwrap();
    let cwd = project.path().to_str();
    let opens = |text: &str| bare_targets(text).unwrap().opens_a_link(cwd);
    // The reader follows no function at all.
    let twice = r#"down() { cd again; }; down; down; printf x > "deep notes.txt""#;
    assert!(bare_targets(twice).is_none_or(|read| read.opens_a_link(cwd)));
    for text in [
        r#"make check > "my notes.txt""#,
        r#"make check > "sub/sub notes.txt""#,
        r#"cd sub && make check > "sub notes.txt""#,
        r#"cd sub; cd ..; make check > "my notes.txt""#,
        r#"cd "$D"; make check > "new notes.txt""#,
        r#""cd" ./sub && make check > "sub notes.txt""#,
        r#"c\d sub && make check > "sub notes.txt""#,
        r#"LC_ALL=C cd sub && make check > "sub notes.txt""#,
        r#"cd ~/sub; printf x > "sub notes.txt""#,
        r#"pushd ~/sub; make check > "new notes.txt""#,
        r#"CDPATH=/srv; cd app; make check > "new notes.txt""#,
        r#"CDPATH=/srv cd app; make check > "new notes.txt""#,
        r#"time cd sub; make check > "sub notes.txt""#,
        r#"command cd sub && make check > "sub notes.txt""#,
        r#"$GO sub && make check > "sub notes.txt""#,
        // The second round of each enters `again/again`.
        r#"for x in a b; do cd ./again; done; printf x > "deep notes.txt""#,
        r#"while make next; do cd again; done; printf x > "deep notes.txt""#,
        r#"until make next; do cd again; done; printf x > "deep notes.txt""#,
        r#"for x in "a b" c; do cd again; done; printf x > "deep notes.txt""#,
        r#"echo "it's"; for x in a b; do cd again; done; printf x > "deep notes.txt""#,
        r#"cd sub; alias up='cd ..'; up; make check > "my notes.txt""#,
    ] {
        assert!(opens(text), "{text}");
    }
    for text in [
        r#"make check > "plain notes.txt""#,
        r#"make check > "new notes.txt""#,
        r#"cd sub && make check > "new notes.txt""#,
        r#"FLAG=1; make check > "new notes.txt""#,
        r#"for x in a b; do printf "$x"; done > "new notes.txt""#,
        r#"cd /srv && for x in a b; do printf "$x"; done > "new notes.txt""#,
        r#"printf cd > "new notes.txt""#,
        // Neither runs the step before it again.
        r#"cd sub && printf x > "a b.txt"; for i in 1 2; do echo $i; done"#,
        r#"cd sub && printf x > "notes for review.txt""#,
        r#"echo "wait for it"; cd sub && printf x > "new notes.txt""#,
        r#"echo cd sub; ./tools/check cd-notes > "new notes.txt""#,
        r#"make check > "notes.txt""#,
        r#"LC_ALL=C make check > "new notes.txt""#,
        r#"~/tools/check a > "new notes.txt""#,
    ] {
        assert!(!opens(text), "{text}");
    }
    let unknown = bare_targets(r#"make check > "new notes.txt""#).unwrap();
    assert!(unknown.opens_a_link(None));
}
