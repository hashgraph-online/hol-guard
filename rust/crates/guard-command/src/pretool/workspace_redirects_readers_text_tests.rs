use super::Readers;

const PROGRAM: &str = "python3 - <<'PY'\nprint(1)\nPY";

#[test]
fn readers_on_one_side_leave_the_program_beside_them() {
    for (projected, raw) in [
        (
            "git status --short && python3 -",
            format!("git status --short && {PROGRAM}"),
        ),
        (
            "python3 -\ngit diff --check",
            format!("{PROGRAM}\ngit diff --check"),
        ),
    ] {
        let readers = Readers::of(projected).unwrap();
        assert!(readers.spelled_in(&raw));
        assert_eq!(readers.program(&raw), Some(PROGRAM));
    }
}

#[test]
fn readers_on_both_sides_are_not_taken() {
    for projected in [
        "ls; python3 -; ls",
        "git status --short && python3 -\ngit diff --check",
        "ls pkg\npython3 - | head -5",
    ] {
        assert!(Readers::of(projected).is_none(), "{projected}");
    }
}

/// The projection drops redirects, so a side the raw text spells with one is
/// not the reader the projection shows.
#[test]
fn a_redirect_on_either_side_is_not_a_reader() {
    let lead = Readers::of("ls pkg && python3 -").unwrap();
    let tail = Readers::of("python3 -\nls pkg").unwrap();
    assert!(!lead.spelled_in(&format!("ls pkg > pkg/__init__.py && {PROGRAM}")));
    assert!(!tail.spelled_in(&format!("{PROGRAM}\nls pkg > pkg/__init__.py")));
    assert!(!lead.spelled_in(PROGRAM));
    assert!(!tail.spelled_in(PROGRAM));
}

#[test]
fn ripgrep_configuration_counts_on_either_side() {
    for projected in ["rg x && python3 -", "python3 -\nrg x"] {
        assert!(Readers::of(projected).unwrap().run_configured_ripgrep());
    }
    let plain = Readers::of("rg --no-config x && python3 -").unwrap();
    assert!(!plain.run_configured_ripgrep());
}

#[test]
fn one_program_that_no_pipe_feeds_stands_beside_the_readers() {
    for projected in [
        "python3 -",
        "ls && python3 -\npython3 -",
        "cat x | python3 -\nls",
        "PYTHONPATH=/opt/lib python3 -\nls",
        "PYTHONPATH=../lib python3 -\nls",
        "FOO=1 python3 -\nls",
        "python3 -\ngit add -A",
        "rm -rf pkg && python3 -",
    ] {
        assert!(Readers::of(projected).is_none(), "{projected}");
    }
}
