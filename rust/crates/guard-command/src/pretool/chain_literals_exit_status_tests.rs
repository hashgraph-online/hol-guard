use super::super::substitute;

#[test]
fn a_saved_exit_status_reads_as_a_number_where_it_is_exited_with() {
    assert_eq!(
        substitute(
            "python -m unittest discover > out.log 2>&1; status=$?; tail -12 out.log; exit $status"
        )
        .as_deref(),
        Some("python -m unittest discover > out.log 2>&1; status=$?; tail -12 out.log; exit 0")
    );
    assert_eq!(
        substitute("pytest; code=\"$?\"; exit \"$code\"").as_deref(),
        Some("pytest; code=\"$?\"; exit \"0\"")
    );
    assert_eq!(
        substitute("pytest; rc=$?; return ${rc}").as_deref(),
        Some("pytest; rc=$?; return 0")
    );
    // `status` carries only a number: any other value leaves its uses alone.
    assert_eq!(substitute("status=src; ls $status"), None);
}

/// Printed text and a comparison treat every number alike, and the label
/// beside it is text, not a name a builtin sets.
#[test]
fn a_saved_exit_status_reads_as_a_number_where_it_is_reported() {
    for (command, expected) in [
        (
            "ls src; rc=$?; echo \"rc=$rc\"",
            "ls src; rc=$?; echo \"rc=0\"",
        ),
        ("ls src; rc=$?; echo rc $rc", "ls src; rc=$?; echo rc 0"),
        (
            "ls src; code=$?; echo \"exit ${code}\"; exit $code",
            "ls src; code=$?; echo \"exit 0\"; exit 0",
        ),
        (
            "ls src; rc=$?; printf 'rc=%d %3s%%\\n' $rc \"$rc\"",
            "ls src; rc=$?; printf 'rc=%d %3s%%\\n' 0 \"0\"",
        ),
        (
            "ls src; rc=$?; printf \"rc=$rc\\n\"",
            "ls src; rc=$?; printf \"rc=0\\n\"",
        ),
        (
            "ls src | tail -3; rc=${PIPESTATUS[0]}; echo \"rc=$rc\"",
            "ls src | tail -3; rc=${PIPESTATUS[0]}; echo \"rc=0\"",
        ),
        (
            "ls src | tail -3; echo rc ${PIPESTATUS[0]}",
            "ls src | tail -3; echo rc 0",
        ),
        (
            "ls src; rc=$?; [ $rc -eq 0 ] && echo ok",
            "ls src; rc=$?; [ 0 -eq 0 ] && echo ok",
        ),
        (
            "ls src; rc=$?; test \"$rc\" != 0 && echo no",
            "ls src; rc=$?; test \"0\" != 0 && echo no",
        ),
    ] {
        // The sink's shell must read `PIPESTATUS` for the stage form to count.
        if command.contains("PIPESTATUS") && !reads_pipestatus() {
            assert_eq!(substitute(command), None, "{command}");
            continue;
        }
        assert_eq!(substitute(command).as_deref(), Some(expected), "{command}");
    }
}

fn reads_pipestatus() -> bool {
    let after_dollar: Vec<char> = "{PIPESTATUS[0]}".chars().collect();
    crate::pretool::workspace_contained::first_stage_status(&after_dollar).is_some()
}

/// Only the first stage's entry is read as the status.
#[test]
fn another_stage_status_is_not_read_as_the_status() {
    for command in [
        "ls src | tail -3; rc=${PIPESTATUS[1]}; echo \"rc=$rc\"",
        "ls src | tail -3; rc=\"${pipestatus[1]}\"; echo $rc",
        "ls src | tail -3; echo rc ${PIPESTATUS[1]}",
    ] {
        assert!(
            substitute(command).is_none_or(|text| !text.contains("rc 0")
                && !text.contains("rc=0")
                && !text.contains("echo 0")),
            "{command}"
        );
    }
}

/// Another status could name another file or option, so any other use stays
/// unresolved.
#[test]
fn a_saved_exit_status_stays_unresolved_where_its_number_matters() {
    for command in [
        "pytest; rc=$?; head -$rc out.log",
        "pytest; rc=$?; cat logs/$rc",
        "pytest; rc=$?; echo \"rc=$rc\" > \"$rc\"",
        "pytest; rc=$?; echo x >logs/$rc",
        "pytest; rc=$?; echo \"rc=$rc\" | xargs cat",
        "pytest; rc=$?; echo \"$(cat logs/$rc)\"",
        "pytest; rc=$?; printf -v n rc=$rc; cat $n",
        "pytest; rc=$?; printf 'a%n' rc=$rc",
        "pytest; rc=$?; printf \"%${rc}n\" rc=$rc",
        "pytest; rc=$?; printf \"$f\" rc=$rc",
        "pytest; rc=$?; [ -f logs/$rc ] && cat logs/$rc",
        "pytest | tail -1; cat logs/${PIPESTATUS[0]}",
        "test x = y; rc=$?; cat \"$rc\"",
        "pytest; rc=$?; cat $rc",
        "pytest; rc=$?; exit $rc extra",
        "pytest; rc=$?; ls $rc; exit $rc",
    ] {
        let substituted = substitute(command);
        assert!(
            substituted
                .as_deref()
                .is_none_or(|text| !text.contains("cat 0")
                    && !text.contains("ls 0")
                    && !text.contains("-0")
                    && !text.contains("/0")
                    && !text.contains("rc=0")
                    && !text.contains("0 extra")),
            "{command}: {substituted:?}"
        );
    }
}

/// Single quotes keep `$?` literal, and `${?}` is not read as the status.
#[test]
fn only_an_expanding_spelling_saves_the_status() {
    for command in [
        "pytest; rc='$?'; exit $rc",
        "pytest; rc='${?}'; exit $rc",
        "pytest; rc=${?}; exit $rc",
        "pytest; rc=\"${?}\"; exit $rc",
    ] {
        assert_eq!(substitute(command), None, "{command}");
    }
}
