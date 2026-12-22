use super::Readers;

const RAW: &str = "git status --short && python3 - <<'PY'\nprint(1)\nPY\ngit diff --check";

#[test]
fn readers_on_both_sides_leave_the_program_between_them() {
    let readers = Readers::of("git status --short && python3 -\ngit diff --check").unwrap();
    assert!(readers.spelled_in(RAW));
    assert_eq!(readers.program(RAW), Some("python3 - <<'PY'\nprint(1)\nPY"));
}

#[test]
fn a_lead_and_a_tail_on_the_heredoc_line_are_both_read() {
    let readers = Readers::of("ls pkg\npython3 - | head -5").unwrap();
    assert!(readers.spelled_in("ls pkg\npython3 - <<'PY' | head -5\nprint(1)\nPY"));
    assert!(!readers.spelled_in("ls pkg\npython3 - <<'PY' | head -5\nprint(1)\nPY\nrm -rf pkg"));
}

/// The projection drops redirects, so a side the raw text spells with one is
/// not the reader the projection shows.
#[test]
fn a_redirect_on_either_side_is_not_a_reader() {
    let readers = Readers::of("ls pkg && python3 -\nls pkg").unwrap();
    for command in [
        "ls pkg > pkg/__init__.py && python3 - <<'PY'\nprint(1)\nPY\nls pkg",
        "ls pkg && python3 - <<'PY'\nprint(1)\nPY\nls pkg > pkg/__init__.py",
        "python3 - <<'PY'\nprint(1)\nPY\nls pkg",
        "ls pkg && python3 - <<'PY'\nprint(1)\nPY",
    ] {
        assert!(!readers.spelled_in(command), "{command:?}");
    }
}

#[test]
fn ripgrep_configuration_counts_on_either_side() {
    for projected in ["rg x && python3 -\nls", "ls && python3 -\nrg x"] {
        assert!(Readers::of(projected).unwrap().run_configured_ripgrep());
    }
    let plain = Readers::of("rg --no-config x && python3 -\nls").unwrap();
    assert!(!plain.run_configured_ripgrep());
}

#[test]
fn one_program_that_no_pipe_feeds_stands_between_the_readers() {
    for projected in [
        "python3 -",
        "ls && python3 -\npython3 -",
        "cat x | python3 -\nls",
        "PYTHONPATH=/opt/lib python3 -\nls",
        "PYTHONPATH=../lib python3 -\nls",
        "FOO=1 python3 -\nls",
        "ls && python3 -\ngit add -A",
        "rm -rf pkg && python3 -\nls",
    ] {
        assert!(Readers::of(projected).is_none(), "{projected}");
    }
}
