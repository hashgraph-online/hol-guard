use super::*;

fn args(words: &[&str]) -> Vec<String> {
    words.iter().map(|word| (*word).to_owned()).collect()
}

fn installed() -> bool {
    git_usr_tool("cut").is_some()
}

#[test]
fn a_cut_stage_runs_as_the_installed_git_tool() {
    if !installed() {
        return;
    }
    let (stdout, _, status) = matched_within(
        b"PASS ./sum.test.js\nTests: 1 passed\n",
        "cut",
        &args(&["-c1-4"]),
        1024,
    )
    .expect("ran");
    assert_eq!(status, 0);
    assert_eq!(stdout, b"PASS\nTest\n");
}

#[test]
fn egrep_keeps_its_extended_switch_and_status() {
    if !installed() {
        return;
    }
    let (stdout, _, status) = matched_within(
        b"jest-cli\nother\n",
        "egrep",
        &args(&["jest|nothing"]),
        1024,
    )
    .expect("ran");
    assert_eq!((stdout.as_slice(), status), (b"jest-cli\n".as_slice(), 0));
    let (_, _, missed) =
        matched_within(b"other\n", "grep", &args(&["-q", "jest"]), 1024).expect("ran");
    assert_eq!(missed, 1);
}

#[test]
fn a_tool_git_does_not_ship_stays_missing() {
    let (stdout, stderr, status) =
        matched_within(b"x\n", "rg", &args(&["x"]), 1024).expect("answered");
    assert!(stdout.is_empty());
    assert_eq!(stderr, b"hol-guard: rg: not found\n");
    assert_eq!(status, 127);
}

#[test]
fn output_past_the_bound_fails_the_stage() {
    if !installed() {
        return;
    }
    assert!(matched_within(b"0123456789\n", "cat", &[], 4).is_none());
}

#[test]
fn grep_glob_pattern_reads_stdin_only() {
    let Some(binary) = git_usr_tool("grep") else {
        return;
    };
    let fixture = tempfile::tempdir().expect("isolated fixture");
    for name in [".guard-fixture-a", ".guard-fixture-b"] {
        std::fs::write(fixture.path().join(name), b"SYNTHETIC_FILE_MARKER\n")
            .expect("write synthetic fixture");
    }
    let mut command = filter_command(&binary, None, &args(&[".*"])).expect("literal pattern");
    command.current_dir(fixture.path());
    let (stdout, stderr, status) = run(command, b"STDIN_MARKER\n", 1024, 1024).expect("ran");
    assert_eq!(status, 0);
    assert_eq!(stdout, b"STDIN_MARKER\n");
    assert!(stderr.is_empty());
}

#[test]
fn ambiguous_msys_argument_forms_fail_closed() {
    let binary = Path::new("unused.exe");
    for argument in ["a'b", "a\"b", "a\\b", "a\tb", "a\nb", "a\0b"] {
        assert!(
            filter_command(binary, None, &args(&[argument])).is_none(),
            "ambiguous argument must not spawn a filter: {argument:?}"
        );
    }
    for argument in [".*", "[0-9]+", "two words", "-c1-120"] {
        assert!(filter_command(binary, None, &args(&[argument])).is_some());
    }
}
