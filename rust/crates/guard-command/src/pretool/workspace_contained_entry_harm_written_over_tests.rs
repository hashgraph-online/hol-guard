#![cfg(unix)]

use super::overwrites_what_it_moved;

#[test]
fn only_a_write_over_the_moved_file_counts() {
    let ws = crate::pretool::workspace_contained_tests::workspace("written-over", true);
    std::fs::write(ws.join("draft.txt"), "one\n").unwrap();
    for (command, held) in [
        ("mv draft.txt spare.txt && printf x > spare.txt", true),
        ("mv draft.txt spare.txt; printf x > ./spare.txt", true),
        ("mv draft.txt 'spare.txt' && cp other.txt spare.txt", true),
        ("command mv draft.txt spare.txt && rm spare.txt", true),
        ("mv draft.txt spare.txt && mv other.txt spare.txt", true),
        (
            "mv draft.txt spare.txt && cd . && printf x > spare.txt",
            true,
        ),
        ("mv draft.txt spare.txt", false),
        ("mv draft.txt spare.txt && cat spare.txt", false),
        ("mv draft.txt spare.txt && printf x > draft.txt", false),
        ("mv draft.txt spare.txt && printf x >> spare.txt", false),
        ("mv draft.txt spare.txt && mkdir -p out", false),
        ("mv draft.txt spare.txt && mv spare.txt last.txt", false),
        ("printf x > spare.txt && mv draft.txt spare.txt", false),
        ("mv absent.txt spare.txt; printf x > spare.txt", false),
    ] {
        assert_eq!(overwrites_what_it_moved(command, &ws), held, "{command}");
    }
}

#[test]
fn a_script_handed_to_a_shell_is_read_like_its_own_steps() {
    let ws = crate::pretool::workspace_contained_tests::workspace("written-over-shell", true);
    std::fs::write(ws.join("draft.txt"), "one\n").unwrap();
    for (script, held) in [
        ("mv draft.txt spare.txt; mv other.txt spare.txt", true),
        ("mv draft.txt spare.txt && mv other.txt spare.txt", true),
        ("mv draft.txt spare.txt\nmv other.txt spare.txt", true),
        ("mv draft.txt spare.txt; printf x > spare.txt", true),
        ("LC_ALL=C mv draft.txt spare.txt; rm spare.txt", true),
        ("mv draft.txt spare.txt", false),
        ("mv draft.txt spare.txt; cat spare.txt", false),
        ("mv draft.txt spare.txt; mv other.txt draft.txt", false),
        ("mv draft.txt spare.txt; mv spare.txt last.txt", false),
    ] {
        for shell in [
            "bash -c",
            "sh -c",
            "/bin/bash -lc",
            "bash -e -c",
            "env LC_ALL=C bash -c",
            "LC_ALL=C bash -c",
            "cd . && bash -c",
        ] {
            let command = format!("{shell} '{script}'");
            assert_eq!(overwrites_what_it_moved(&command, &ws), held, "{command}");
        }
        let command = format!("sh -c \"bash -c '{script}'\"");
        assert_eq!(overwrites_what_it_moved(&command, &ws), held, "{command}");
    }
    // The two steps may also stand on both sides of the shell.
    for (command, held) in [
        (
            "bash -c 'mv draft.txt spare.txt' && mv other.txt spare.txt",
            true,
        ),
        (
            "mv draft.txt spare.txt && bash -c 'printf x > spare.txt'",
            true,
        ),
        ("bash -c 'mv draft.txt spare.txt' && cat spare.txt", false),
    ] {
        assert_eq!(overwrites_what_it_moved(command, &ws), held, "{command}");
    }
}

#[test]
fn a_shell_script_is_read_as_the_shell_reads_it() {
    let ws = crate::pretool::workspace_contained_tests::workspace("written-over-read", true);
    std::fs::write(ws.join("draft.txt"), "one\n").unwrap();
    std::fs::create_dir_all(ws.join("sub")).unwrap();
    let both = "mv draft.txt spare.txt; mv other.txt spare.txt";
    let mut deep = both.to_owned();
    for _ in 0..=super::NESTED_SHELLS {
        deep = format!("sh -c '{}'", deep.replace('\'', "'\\''"));
    }
    for (command, held) in [
        // An input redirection, or a group, before or in the script.
        (format!("bash < /dev/null -c '{both}'"), true),
        (format!("< /dev/null bash -c '{both}'"), true),
        (format!("bash -c '{both}' < /dev/null"), true),
        (format!("bash -c '({both})'"), true),
        (format!("bash -c '{{ {both}; }}'"), true),
        (format!("(bash -c '({both})')"), true),
        (
            "bash -c '(mv draft.txt spare.txt); (mv other.txt spare.txt)'".into(),
            true,
        ),
        (
            "mv draft.txt spare.txt; < /dev/null mv other.txt spare.txt".into(),
            true,
        ),
        // Deeper than is read.
        (deep, true),
        // Text that is no command.
        (
            "bash -c 'mv draft.txt spare.txt # then; mv other.txt spare.txt'".into(),
            false,
        ),
        (
            "bash -c 'mv draft.txt spare.txt\ncat <<E\nmv other.txt spare.txt\nE\n'".into(),
            false,
        ),
        // A syntax check runs nothing, unless something takes that back.
        (format!("bash -n -c '{both}'"), false),
        (format!("bash -nc '{both}'"), false),
        (format!("bash -n +n -c '{both}'"), true),
        (format!("bash -n -i -c '{both}'"), true),
        (format!("bash -n -c -i '{both}'"), true),
        (format!("bash -c -i '{both}'"), true),
        (format!("bash -c -o pipefail '{both}'"), true),
        (format!("bash -c -e +x '{both}'"), true),
        (format!("bash -c '{both}' -n"), true),
        // A `cd` in a shell ends with it.
        (
            "bash -c 'cd sub'; mv draft.txt spare.txt; printf x > sub/spare.txt".into(),
            false,
        ),
        (
            "bash -c 'mv draft.txt spare.txt; cd sub' && printf x > sub/spare.txt".into(),
            false,
        ),
        (
            "bash -c 'cat <<EOF\nmv draft.txt spare.txt\nprintf x > spare.txt\nEOF'".into(),
            false,
        ),
        (
            "bash -c 'cd sub; mv ../draft.txt ../spare.txt'; printf x > spare.txt".into(),
            true,
        ),
        // A move by any other spelling, and one into a folder.
        (
            "bash -c 'mv ./sub/../draft.txt ../ws.txt; printf x > ../ws.txt'".into(),
            true,
        ),
        (
            "bash -c 'mv -T draft.txt .spare; printf x > .spare'".into(),
            true,
        ),
        (
            "bash -c 'mv draft.txt sub; printf x > sub/draft.txt'".into(),
            true,
        ),
        (
            "bash -c 'mv -t sub draft.txt; printf x > sub/draft.txt'".into(),
            true,
        ),
        ("bash -c 'mv draft.txt sub/; rm -r sub'".into(), true),
        (
            "bash -c 'for f in *.txt; do mv \"$f\" spare; done; printf x > spare'".into(),
            true,
        ),
        ("mv -vtsub draft.txt; printf x > sub/draft.txt".into(), true),
        (
            "mv --target=sub draft.txt; printf x > sub/draft.txt".into(),
            true,
        ),
        (
            "mv draft.txt sub/ && cd sub && printf x > draft.txt".into(),
            true,
        ),
        (
            "mv draft.txt spare.txt; printf x > sub/../spare.txt".into(),
            true,
        ),
        (
            "mv draft.txt spare.txt; if true; then printf x > spare.txt; fi".into(),
            true,
        ),
        // Two files moved into one folder keep their own names there.
        (
            "mkdir -p out && mv draft.txt out/ && mv other.txt out/".into(),
            false,
        ),
        ("mv draft.txt sub && mv other.txt sub".into(), false),
        // A new file under the old name loses nothing.
        (
            "bash -c 'mv draft.txt sub/; printf x > draft.txt'".into(),
            false,
        ),
        (
            "cd sub && mv note.txt old/ && printf x > note.txt".into(),
            false,
        ),
        // Past a `cd` a name may be spelled from anywhere.
        (
            "cd sub && mv note.txt spare.txt && printf x > ../sub/spare.txt".into(),
            true,
        ),
        (
            "cd sub && mv note.txt spare.txt && printf x > spare.txt".into(),
            true,
        ),
    ] {
        assert_eq!(overwrites_what_it_moved(&command, &ws), held, "{command}");
    }
}

#[test]
fn a_moved_file_is_followed_to_its_last_name() {
    let ws = crate::pretool::workspace_contained_tests::workspace("written-over-again", true);
    std::fs::write(ws.join("draft.txt"), "one\n").unwrap();
    std::fs::write(ws.join("other.txt"), "two\n").unwrap();
    std::fs::create_dir_all(ws.join("sub/deep")).unwrap();
    std::fs::create_dir_all(ws.join("src")).unwrap();
    std::fs::write(ws.join("src/main.txt"), "three\n").unwrap();
    std::os::unix::fs::symlink("sub/deep", ws.join("link")).unwrap();
    for (steps, held) in [
        // Moved on once more, or twice, or into a folder.
        (
            "mv draft.txt spare.txt; mv spare.txt last.txt; printf x > last.txt",
            true,
        ),
        (
            "mv draft.txt a.txt; mv a.txt b.txt; mv b.txt c.txt; rm c.txt",
            true,
        ),
        (
            "mv draft.txt a.txt; mv ./a.txt sub/; printf x > sub/a.txt",
            true,
        ),
        (
            "mv draft.txt a.txt; mv a.txt sub/b.txt; cd sub; printf x > b.txt",
            true,
        ),
        (
            "mv draft.txt sub/; mv sub/draft.txt last.txt; printf x > last.txt",
            true,
        ),
        (
            "mv draft.txt a.txt; mv a.txt b.txt; printf x > draft.txt",
            false,
        ),
        (
            "mv absent.txt a.txt; mv a.txt b.txt; printf x > b.txt",
            false,
        ),
        (
            "mv draft.txt a.txt; mv other.txt draft.txt; mv a.txt other.txt",
            false,
        ),
        // A folder takes the files in it along.
        ("mv src lib; printf x > lib/main.txt", true),
        (
            "mv src lib; mv lib/main.txt last.txt; printf x > last.txt",
            true,
        ),
        ("mv src sub/; printf x > sub/src/main.txt", true),
        ("mv src lib; cd lib; printf x > main.txt", true),
        ("mv src lib; printf x > lib/new.txt", false),
        // The old name, spelled from a folder entered on the way.
        (
            "mv draft.txt sub/ && cd sub && printf x > ../draft.txt",
            false,
        ),
        (
            "mv draft.txt sub/ && cd sub/deep && printf x > ../../draft.txt",
            false,
        ),
        (
            "mv draft.txt sub/ && cd sub/deep && printf x > ../draft.txt",
            true,
        ),
        (
            "mv draft.txt sub/ && cd link && printf x > ../draft.txt",
            true,
        ),
        (
            "mv draft.txt sub/ && cd absent && printf x > ../draft.txt",
            true,
        ),
        (
            "mv draft.txt sub/ && cd $D && printf x > ../draft.txt",
            true,
        ),
        (
            "mv src/main.txt main.txt; cd src; cd ../sub; printf x > ../main.txt",
            true,
        ),
        (
            "mv draft.txt ../ && cd sub && printf x > ../../draft.txt",
            true,
        ),
    ] {
        for command in [
            steps.to_owned(),
            format!("bash -c '{steps}'"),
            format!("bash -c $'{steps}'"),
        ] {
            assert_eq!(overwrites_what_it_moved(&command, &ws), held, "{command}");
        }
    }
}

#[test]
fn a_word_with_written_out_escapes_ends_where_the_shell_ends_it() {
    let ws = crate::pretool::workspace_contained_tests::workspace("written-over-ansi", true);
    std::fs::write(ws.join("draft.txt"), "one\n").unwrap();
    let both = "mv draft.txt spare.txt; printf x > spare.txt";
    let mut missed = Vec::new();
    for script in [
        format!("printf %s $'a\\' # ' \\'; {both}"),
        format!("printf %s $'a\\'b'; {both}"),
        format!("printf %s \\'; {both}"),
        format!("printf %s \\\"; {both}"),
        format!("printf %s \"a\\\"b\"; {both}"),
        format!("printf %s $$'a # '; {both}"),
        format!("printf %s \\$'a # '; {both}"),
        format!("printf x # don't\n{both}"),
        format!("printf %s ${{A:- # }}; {both}"),
        "mv draft.txt $'spare.txt'; printf x > spare.txt".into(),
        "mv draft.txt spare.txt; printf x > $'\\x73pare.txt'".into(),
    ] {
        let quoted = script.replace('\'', "'\\''");
        for command in [script.clone(), format!("bash -c '{quoted}'")] {
            if !overwrites_what_it_moved(&command, &ws) {
                missed.push(command);
            }
        }
    }
    assert!(missed.is_empty(), "{missed:#?}");
    for command in [
        "printf %s $'mv draft.txt spare.txt; printf x > spare.txt'",
        "mv draft.txt spare.txt; printf %s $'it\\'s > spare.txt'",
    ] {
        assert!(!overwrites_what_it_moved(command, &ws), "{command}");
    }
}

#[test]
fn an_edit_in_place_of_the_moved_file_keeps_it() {
    let ws = crate::pretool::workspace_contained_tests::workspace("written-over-edit", true);
    std::fs::write(ws.join("draft.txt"), "port = 1\n").unwrap();
    for (edit, held) in [
        ("sed -i 's/port = 1/port = 2/' spare.txt", false),
        ("sed -i '' 's/port = 1/port = 2/' spare.txt", false),
        ("sed -i.bak -e 's|^port = 1|port = 2|g' spare.txt", false),
        ("sed -i 's/a\\.b/a\\/b/' ./spare.txt", false),
        ("sed -E -i '1s/port/host/; s/one/two/' spare.txt", false),
        ("perl -pi -e 's/port = 1/port = 2/' spare.txt", false),
        ("perl -i -pe 's/port = 1/port = 2/g' spare.txt", false),
        // These lose what the file held, or may.
        ("sed -i 's/^port = .*//' spare.txt", true),
        ("sed -i 's/  .*//' spare.txt", true),
        ("sed -i 's/ab[/]/;s|xy/;d;#|zz|' spare.txt", true),
        ("sed -i 's/ab/cd/' d spare.txt", true),
        ("sed -i 's/ab/c'$'\\x2f;d;#'/ spare.txt", true),
        ("sed -i -e 's/ab/cd/' {-e,d} spare.txt", true),
        ("sed -i.a/b -e 's/ab/cd/' spare.txt", true),
        ("sed -i 's/ab//;s/cd//;s/ef//;s/gh//' spare.txt", true),
        ("perl -pi.keep/* -e 's/ab/cd/' spare.txt", true),
        ("perl -pi -e 's/ab/cd/' spare.txt 'make |'", true),
        ("sed -i d spare.txt", true),
        ("sed -i 's/.*//' spare.txt", true),
        ("sed -i 's/p*.*//' spare.txt", true),
        ("sed -E -i 's/port|.*//' spare.txt", true),
        ("sed -i \"s/$X//\" spare.txt", true),
        ("sed -n -i 's/port/host/' spare.txt", true),
        ("sed -i -e 's/port/host/' -e d spare.txt", true),
        ("sed -i 's/port/host/; d' spare.txt", true),
        ("sed 's/port/host/w spare.txt' other.txt", true),
        ("perl -ni -e 's/port/host/' spare.txt", true),
        ("perl -i -e 's/port/host/' spare.txt", true),
        ("perl -pi -e '$_ = q()' spare.txt", true),
        ("perl -pi -e 's/port/host/; $_ = q()' spare.txt", true),
        ("sed -i 's/port/host/' spare.txt > spare.txt", true),
        (
            "sed -i 's/port/host/' spare.txt && printf x > spare.txt",
            true,
        ),
    ] {
        for joint in [" && ", "; "] {
            let command = format!("mv draft.txt spare.txt{joint}{edit}");
            assert_eq!(overwrites_what_it_moved(&command, &ws), held, "{command}");
        }
    }
}
