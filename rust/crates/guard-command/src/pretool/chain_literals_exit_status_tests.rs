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

/// Another status could name another file or option, so a use outside
/// `exit`/`return` stays unresolved.
#[test]
fn a_saved_exit_status_stays_unresolved_where_its_number_matters() {
    for command in [
        "pytest; rc=$?; head -$rc out.log",
        "pytest; rc=$?; cat logs/$rc",
        "pytest; rc=$?; echo \"rc=$rc\"",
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
