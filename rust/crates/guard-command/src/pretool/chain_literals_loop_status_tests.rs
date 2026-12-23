//! An exit status read or saved inside a loop or a conditional.

use super::super::substitute;

#[test]
fn a_status_a_loop_step_prints_or_compares_is_a_number() {
    for (command, expected) in [
        (
            "for t in a b; do wc -l $t.md; echo $?; done",
            "for t in a b; do wc -l $t.md; echo 0; done",
        ),
        (
            "for t in a b; do wc -l $t.md; echo \"$t rc=$?\"; done",
            "for t in a b; do wc -l $t.md; echo \"$t rc=0\"; done",
        ),
        (
            "for t in a b; do wc -l $t.md; echo $t rc=$?; done",
            "for t in a b; do wc -l $t.md; echo $t rc=0; done",
        ),
        (
            "for t in a b; do wc -l $t.md; [ $? -eq 0 ] && echo ok; done",
            "for t in a b; do wc -l $t.md; [ 0 -eq 0 ] && echo ok; done",
        ),
        (
            "for t in a b; do wc -l $t.md; r=$?; echo \"$t $r\"; done",
            "for t in a b; do wc -l $t.md; r=$?; echo \"$t 0\"; done",
        ),
        (
            "for t in a b; do wc -l $t.md; rc=$?; if [ $rc -ne 0 ]; then echo rc=$rc; fi; echo $rc; done",
            "for t in a b; do wc -l $t.md; rc=$?; if [ 0 -ne 0 ]; then echo rc=0; fi; echo 0; done",
        ),
        (
            "for t in a b; do wc -l $t.md; printf rc=%s \"$?\"; done",
            "for t in a b; do wc -l $t.md; printf rc=%s \"0\"; done",
        ),
        (
            "for t in a b; do wc -l $t.md; printf '%+d\\n' \"$?\"; done",
            "for t in a b; do wc -l $t.md; printf '%+d\\n' \"0\"; done",
        ),
        (
            "for t in a b; do wc -l $t.md; printf '% d\\n' \"$?\"; done",
            "for t in a b; do wc -l $t.md; printf '% d\\n' \"0\"; done",
        ),
        (
            "for t in a b; do wc -l $t.md; printf '%.2d\\n' \"$?\"; done",
            "for t in a b; do wc -l $t.md; printf '%.2d\\n' \"0\"; done",
        ),
        (
            "for t in a b; do wc -l $t.md; printf '%s rc=%d\\n' \"$?\"; done",
            "for t in a b; do wc -l $t.md; printf '%s rc=%d\\n' \"0\"; done",
        ),
        (
            "for t in a b; do wc -l $t.md; printf 'rc=%d\\n' \"$?\"; done",
            "for t in a b; do wc -l $t.md; printf 'rc=%d\\n' \"0\"; done",
        ),
        (
            "if true; then r=$?; if true; then echo $r; else echo $r; fi; fi",
            "if true; then r=$?; if true; then echo 0; else echo 0; fi; fi",
        ),
    ] {
        assert_eq!(substitute(command).as_deref(), Some(expected), "{command}");
    }
}

/// `[` opens no file pattern where it names the command, so what follows the
/// test reads its names as it does behind `test`.
#[test]
fn a_bracket_test_hides_nothing_after_it() {
    assert_eq!(
        substitute("D=docs; [ -d src ] && echo yes; cat $D/a.md").as_deref(),
        Some("D=docs; [ -d src ] && echo yes; cat docs/a.md")
    );
    for command in [
        "D=docs; ls [ab]*; cat $D/a.md",
        "D=docs; [ -n a[bc] ]; cat $D/a.md",
        "D=docs; [ -n $(cat f) ]; cat $D/a.md",
        "D=docs; echo [ ; cat $D/a.md",
    ] {
        assert_eq!(substitute(command), None, "{command}");
    }
}

#[test]
fn a_status_that_could_name_a_file_or_an_option_stays_unread() {
    for command in [
        "for t in a b; do wc -l $t.md; cat $?; done",
        "for t in a b; do wc -l $t.md; cat log-$?; done",
        "for t in a b; do wc -l $t.md; echo $? > $t.log; done",
        "for t in a b; do wc -l $t.md; r=$?; cat $r; done",
        "for t in a b; do wc -l $t.md; r=$?; head -$r $t.md; done",
        "for t in a b; do wc -l $t.md; r='$?'; echo $r; done",
        // The name holds a status only where the assignment ran.
        "for t in a b; do if test -f $t; then r=$?; fi; echo $r; done",
        "for t in a b; do if test -f $t; then r=$?; else echo $r; fi; done",
        "if false; then r=$?; else if true; then echo $r; fi; fi",
        "if false; then r=$?; else while true; do echo $r; done; fi",
        "if false; then r=$?; elif true; then echo $r; fi",
        "for t in a b; do wc -l $t.md; r=$?; done; echo $r",
        // `printf` sets a variable with these.
        "for t in a b; do wc -l $t.md; printf -v r=%s \"$?\"; done",
        "for t in a b; do wc -l $t.md; printf r=%n \"$?\"; done",
        "for t in a b; do wc -l $t.md; printf %d t=5 \"$?\"; done",
        "for t in 1 2; do wc -l $t.md; printf %d t++ \"$?\"; done",
        "for t in 1 2; do wc -l $t.md; printf %d --t \"$?\"; done",
        "for t in 1 2; do wc -l $t.md; printf '%s %d' \"$?\" t++; done",
        "for t in 1 2; do wc -l $t.md; printf '%s %d' x \"$?\" x t++; done",
        "for t in a b; do wc -l $t.md; printf %.0f \"$?\"; done",
        // Names a shell or a program reads.
        "for t in a b; do wc -l $t.md; PATH=$?; echo $PATH; done",
        "for t in a b; do wc -l $t.md; IFS=$?; echo $IFS; done",
        // Another value stands in the name on some pass.
        "f=a.log; for t in a b; do cat $f; f=$?; echo $f; done",
        "for t in a b; do wc -l $t.md; r=$?; echo $r; r=$t; done",
        "for t in a b; do wc -l $t.md; t=$?; echo $t; done",
        "for t in a b; do wc -l $t.md; r=$? s=$t; echo $r; done",
    ] {
        assert_eq!(substitute(command), None, "{command}");
    }
}
